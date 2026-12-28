/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
 */

package awgtunnel

import (
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"

	"verqis-service/internal/netstate"
	"verqis-service/internal/route"
)

// uplinkRows reads what choosing the uplink looks at, and a test stands in for it.
type uplinkRows struct {
	routes      func(family winipcfg.AddressFamily) ([]winipcfg.MibIPforwardRow2, error)
	link        func(luid winipcfg.LUID) (*winipcfg.MibIfRow2, error)
	ipInterface func(luid winipcfg.LUID, family winipcfg.AddressFamily) (*winipcfg.MibIPInterfaceRow, error)
	internet    func() map[uint64]netstate.Reach
}

var systemRows = uplinkRows{
	routes:      winipcfg.GetIPForwardTable2,
	link:        winipcfg.LUID.Interface,
	ipInterface: winipcfg.LUID.IPInterface,
	internet:    netstate.Internet,
}

// errUnreadUplink is a default route whose interface could not be read: the
// choice may be missing the very uplink it should take.
var errUnreadUplink = errors.New("a default route's interface could not be read")

// defaultUplink is the first default route outside the tunnel by
// [route.RankGateways], zero for none (which resets IP_UNICAST_IF). [held] stays
// while its route does, as the tunnel's filters may cut every adapter's probe.
func defaultUplink(rows uplinkRows, family winipcfg.AddressFamily, ourLUID, held winipcfg.LUID) (winipcfg.LUID, uint32, error) {
	r, err := rows.routes(family)
	if err != nil {
		return 0, 0, err
	}
	internet := rows.internet()
	var unread error
	var candidates []route.GatewayCandidate
	heldIndex, heldUnread := uint32(0), false
	failed := func(row *winipcfg.MibIPforwardRow2, err error) {
		if absent(err) {
			return
		}
		unread = fmt.Errorf("%w: %w", errUnreadUplink, err)
		if row.InterfaceLUID == held {
			heldIndex, heldUnread = row.InterfaceIndex, true
		}
	}
	for i := range r {
		if r[i].DestinationPrefix.PrefixLength != 0 || r[i].InterfaceLUID == ourLUID {
			continue
		}
		ifrow, err := rows.link(r[i].InterfaceLUID)
		if err != nil {
			failed(&r[i], err)
			continue
		}
		if ifrow.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}

		iface, err := rows.ipInterface(r[i].InterfaceLUID, family)
		if err != nil {
			failed(&r[i], err)
			continue
		}

		candidates = append(candidates, route.GatewayCandidate{
			Gateway: route.Gateway{
				LUID:   uint64(r[i].InterfaceLUID),
				Index:  r[i].InterfaceIndex,
				Metric: r[i].Metric + iface.Metric,
			},
			Up:       true,
			Internet: internet[uint64(r[i].InterfaceLUID)].Of(uint16(family)),
		})
	}
	if held != 0 && !slices.ContainsFunc(candidates, func(c route.GatewayCandidate) bool { return c.Internet }) {
		if heldUnread {
			return held, heldIndex, unread
		}
		for _, candidate := range candidates {
			if winipcfg.LUID(candidate.LUID) == held {
				return held, candidate.Index, unread
			}
		}
	}
	ranked := route.RankGateways(candidates, uint64(ourLUID))
	if len(ranked) == 0 {
		return 0, 0, unread
	}
	return winipcfg.LUID(ranked[0].LUID), ranked[0].Index, unread
}

// bindSocketRoute binds to the best uplink it could read. A route it could not
// read fails the pass, so the monitor tries again. With nothing else read, the
// binding stays as it was.
func bindSocketRoute(rows uplinkRows, family winipcfg.AddressFamily, binder conn.BindSocketToInterface, ourLUID winipcfg.LUID, lastLUID *winipcfg.LUID, lastIndex *uint32, blackholeWhenLoop bool) error {
	luid, index, unread := defaultUplink(rows, family, ourLUID, *lastLUID)
	if unread != nil && (!errors.Is(unread, errUnreadUplink) || index == 0) {
		return unread
	}
	if luid == *lastLUID && index == *lastIndex {
		return unread
	}
	blackhole := blackholeWhenLoop && index == 0
	var err error
	switch family {
	case windows.AF_INET:
		log.Printf("Binding v4 socket to interface %d (blackhole=%v)", index, blackhole)
		err = binder.BindSocketToInterface4(index, blackhole)
	case windows.AF_INET6:
		log.Printf("Binding v6 socket to interface %d (blackhole=%v)", index, blackhole)
		err = binder.BindSocketToInterface6(index, blackhole)
	}
	if err != nil {
		// Whichever uplink the next pass takes, the one before included, is asked for again.
		*lastIndex = ^uint32(0)
		return err
	}
	*lastLUID = luid
	*lastIndex = index
	return unread
}

// sizeByUplink tells [sizes] what the uplink [luid] carries. No uplink is told
// as zero, one that could not be read as nothing.
func sizeByUplink(rows uplinkRows, family winipcfg.AddressFamily, luid winipcfg.LUID, sizes *sizer) error {
	mtu := uint32(0)
	if luid != 0 {
		link, err := rows.link(luid)
		if err != nil {
			return err
		}
		network, err := rows.ipInterface(luid, family)
		if err != nil {
			return err
		}
		if mtu = route.CarriedMTU(link.MTU, network.NLMTU); mtu == 0 {
			return nil
		}
	}
	return sizes.uplink(family, mtu)
}

// routeMonitor follows one family's default routes. [routeMonitor.Close] ends
// its subscriptions, its timer and a pass already under way together, so no
// pass of a monitor that was replaced lands after its successor's.
type routeMonitor struct {
	apply     func() error
	callbacks []winipcfg.ChangeCallback
	// unwatch ends the watch on which adapters reach the internet, nil for none.
	unwatch func()

	mutex      sync.Mutex
	closed     bool
	firstBurst time.Time
	retry      time.Duration
	timer      *time.Timer
}

const (
	burstQuiet = 150 * time.Millisecond
	burstLimit = 2 * time.Second
	retryFirst = time.Second
	retryLast  = 30 * time.Second
)

func newRouteMonitor(apply func() error) *routeMonitor {
	m := &routeMonitor{apply: apply}
	m.timer = time.AfterFunc(time.Hour, m.fire)
	m.timer.Stop()
	return m
}

func (m *routeMonitor) fire() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.firstBurst = time.Time{}
	m.run()
}

func (m *routeMonitor) bump() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.closed {
		return
	}
	m.timer.Reset(burstQuiet)
	if m.firstBurst.IsZero() {
		m.firstBurst = time.Now()
	} else if time.Since(m.firstBurst) > burstLimit {
		m.firstBurst = time.Time{}
		m.timer.Stop()
		m.run()
	}
}

// run is called with [routeMonitor.mutex] held. A pass that failed is tried
// again later even when no further event comes.
func (m *routeMonitor) run() {
	if m.closed {
		return
	}
	if err := m.apply(); err != nil {
		m.retry = min(max(2*m.retry, retryFirst), retryLast)
		log.Printf("Following the default route failed, trying again in %v: %v", m.retry, err)
		m.timer.Reset(m.retry)
		return
	}
	m.retry = 0
}

// watch subscribes the monitor and passes once more: a change between the
// first pass and the subscriptions brings no event of its own.
func (m *routeMonitor) watch(subscribe func() error) error {
	if err := subscribe(); err != nil {
		return err
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.run()
	return nil
}

func (m *routeMonitor) Close() {
	for _, callback := range m.callbacks {
		callback.Unregister()
	}
	if m.unwatch != nil {
		m.unwatch()
	}
	m.mutex.Lock()
	m.closed = true
	m.timer.Stop()
	m.mutex.Unlock()
}

func monitorDefaultRoutes(family winipcfg.AddressFamily, binder conn.BindSocketToInterface, sizes *sizer, blackholeWhenLoop bool, tun *tun.NativeTun) (*routeMonitor, error) {
	ourLUID := winipcfg.LUID(tun.LUID())
	lastLUID := winipcfg.LUID(0)
	lastIndex := ^uint32(0)
	doIt := func() error {
		err := bindSocketRoute(systemRows, family, binder, ourLUID, &lastLUID, &lastIndex, blackholeWhenLoop)
		if err != nil {
			return err
		}
		return sizeByUplink(systemRows, family, lastLUID, sizes)
	}
	err := doIt()
	if err != nil {
		return nil, err
	}

	m := newRouteMonitor(doIt)
	err = m.watch(func() error {
		cbr, err := winipcfg.RegisterRouteChangeCallback(func(notificationType winipcfg.MibNotificationType, route *winipcfg.MibIPforwardRow2) {
			if route != nil && route.DestinationPrefix.PrefixLength == 0 {
				m.bump()
			}
		})
		if err != nil {
			return err
		}
		cbi, err := winipcfg.RegisterInterfaceChangeCallback(func(notificationType winipcfg.MibNotificationType, iface *winipcfg.MibIPInterfaceRow) {
			if notificationType == winipcfg.MibParameterNotification {
				m.bump()
			}
		})
		if err != nil {
			cbr.Unregister()
			return err
		}
		m.callbacks = []winipcfg.ChangeCallback{cbr, cbi}
		m.unwatch = netstate.WatchInternet(m.bump)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}
