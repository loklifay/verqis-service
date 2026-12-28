/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
 */

package awgtunnel

import (
	"log"
	"sync"

	"golang.org/x/sys/windows"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/services"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"

	"verqis-service/internal/awgtunnel/firewall"
)

type interfaceWatcherError struct {
	serviceError services.Error
	err          error
}
type interfaceWatcherEvent struct {
	luid   winipcfg.LUID
	family winipcfg.AddressFamily
}
type interfaceWatcher struct {
	errors chan interfaceWatcherError

	binder conn.BindSocketToInterface
	conf   *conf.Config
	tun    *tun.NativeTun
	sizes  *sizer

	setupMutex              sync.Mutex
	interfaceChangeCallback winipcfg.ChangeCallback
	routes4                 *routeMonitor
	routes6                 *routeMonitor
	storedEvents            []interfaceWatcherEvent

	// closing is set before Unregister, which waits for a queued callback holding a mutex the monitor needs.
	closing bool
}

func hasDefaultRoute(family winipcfg.AddressFamily, peers []conf.Peer) bool {
	var (
		foundV401    bool
		foundV41281  bool
		foundV600001 bool
		foundV680001 bool
		foundV400    bool
		foundV600    bool
		v40          = [4]byte{}
		v60          = [16]byte{}
		v48          = [4]byte{0x80}
		v68          = [16]byte{0x80}
	)
	for _, peer := range peers {
		for _, allowedip := range peer.AllowedIPs {
			if allowedip.Cidr == 1 && len(allowedip.IP) == 16 && allowedip.IP.Equal(v60[:]) {
				foundV600001 = true
			} else if allowedip.Cidr == 1 && len(allowedip.IP) == 16 && allowedip.IP.Equal(v68[:]) {
				foundV680001 = true
			} else if allowedip.Cidr == 1 && len(allowedip.IP) == 4 && allowedip.IP.Equal(v40[:]) {
				foundV401 = true
			} else if allowedip.Cidr == 1 && len(allowedip.IP) == 4 && allowedip.IP.Equal(v48[:]) {
				foundV41281 = true
			} else if allowedip.Cidr == 0 && len(allowedip.IP) == 16 && allowedip.IP.Equal(v60[:]) {
				foundV600 = true
			} else if allowedip.Cidr == 0 && len(allowedip.IP) == 4 && allowedip.IP.Equal(v40[:]) {
				foundV400 = true
			}
		}
	}
	if family == windows.AF_INET {
		return foundV400 || (foundV401 && foundV41281)
	} else if family == windows.AF_INET6 {
		return foundV600 || (foundV600001 && foundV680001)
	}
	return false
}

func (iw *interfaceWatcher) setup(family winipcfg.AddressFamily) {
	routes := iw.routesOf(family)
	if routes == nil {
		return
	}
	ipversion := "v4"
	if family == windows.AF_INET6 {
		ipversion = "v6"
	}
	if *routes != nil {
		(*routes).Close()
		*routes = nil
	}
	var err error

	log.Printf("Monitoring default %s routes", ipversion)
	*routes, err = iw.monitor(family, iw.conf)
	if err != nil {
		iw.errors <- interfaceWatcherError{services.ErrorBindSocketsToDefaultRoutes, err}
		return
	}

	log.Printf("Setting device %s addresses", ipversion)
	err = configureInterface(family, iw.conf, iw.tun)
	if err != nil {
		iw.errors <- interfaceWatcherError{services.ErrorSetNetConfig, err}
		return
	}
	if err = iw.sizes.family(family); err != nil {
		iw.errors <- interfaceWatcherError{services.ErrorSetNetConfig, err}
	}
}

func (iw *interfaceWatcher) routesOf(family winipcfg.AddressFamily) **routeMonitor {
	switch family {
	case windows.AF_INET:
		return &iw.routes4
	case windows.AF_INET6:
		return &iw.routes6
	}
	return nil
}

func watchInterface() (*interfaceWatcher, error) {
	iw := &interfaceWatcher{
		errors: make(chan interfaceWatcherError, 2),
	}
	var err error
	iw.interfaceChangeCallback, err = winipcfg.RegisterInterfaceChangeCallback(iw.changed)
	if err != nil {
		return nil, err
	}
	return iw, nil
}

func (iw *interfaceWatcher) changed(notificationType winipcfg.MibNotificationType, iface *winipcfg.MibIPInterfaceRow) {
	iw.setupMutex.Lock()
	defer iw.setupMutex.Unlock()

	if notificationType != winipcfg.MibAddInstance || iw.closing {
		return
	}
	if iw.tun == nil {
		iw.storedEvents = append(iw.storedEvents, interfaceWatcherEvent{iface.InterfaceLUID, iface.Family})
		return
	}
	if iface.InterfaceLUID != winipcfg.LUID(iw.tun.LUID()) {
		return
	}
	iw.setup(iface.Family)
}

func (iw *interfaceWatcher) Configure(binder conn.BindSocketToInterface, conf *conf.Config, tun *tun.NativeTun) {
	iw.setupMutex.Lock()
	defer iw.setupMutex.Unlock()
	if iw.closing {
		return
	}

	iw.binder, iw.conf, iw.tun = binder, conf, tun
	iw.sizes = newSizer(tun, conf)
	for _, event := range iw.storedEvents {
		if event.luid == winipcfg.LUID(iw.tun.LUID()) {
			iw.setup(event.family)
		}
	}
	iw.storedEvents = nil
}

func (iw *interfaceWatcher) Destroy() {
	iw.setupMutex.Lock()
	iw.closing = true
	iw.storedEvents = nil
	routes4, routes6 := iw.routes4, iw.routes6
	interfaceChangeCallback := iw.interfaceChangeCallback
	tun := iw.tun
	iw.setupMutex.Unlock()

	if interfaceChangeCallback != nil {
		interfaceChangeCallback.Unregister()
	}
	for _, routes := range []*routeMonitor{routes4, routes6} {
		if routes != nil {
			routes.Close()
		}
	}

	iw.setupMutex.Lock()
	if interfaceChangeCallback == iw.interfaceChangeCallback {
		iw.interfaceChangeCallback = nil
	}
	if iw.routes4 == routes4 {
		iw.routes4 = nil
	}
	if iw.routes6 == routes6 {
		iw.routes6 = nil
	}
	firewall.DisableFirewall()
	if tun != nil && iw.tun == tun {
		// Windows dislikes destroying interfaces that still have routes, so remove them first.
		luid := winipcfg.LUID(tun.LUID())
		luid.FlushRoutes(windows.AF_INET)
		luid.FlushIPAddresses(windows.AF_INET)
		luid.FlushDNS(windows.AF_INET)
		luid.FlushRoutes(windows.AF_INET6)
		luid.FlushIPAddresses(windows.AF_INET6)
		luid.FlushDNS(windows.AF_INET6)
	}
	iw.setupMutex.Unlock()
}
