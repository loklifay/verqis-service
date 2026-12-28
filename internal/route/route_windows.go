package route

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	familyV4 = winipcfg.AddressFamily(windows.AF_INET)
	familyV6 = winipcfg.AddressFamily(windows.AF_INET6)

	// Below a physical interface's metric, so the tunnel wins wherever it has a route.
	defaultMetric = 5
)

type Adapter struct {
	luid winipcfg.LUID
	name string
	// table is nil for the system's.
	table routeTable
}

// Find waits for the adapter named [name]: tun2socks returns before Windows
// registers it.
func Find(name string, timeout time.Duration) (*Adapter, error) {
	var found *Adapter
	look := func() bool {
		adapters, err := winipcfg.GetAdaptersAddresses(
			winipcfg.AddressFamily(windows.AF_UNSPEC),
			winipcfg.GAAFlagIncludeAllInterfaces,
		)
		if err != nil {
			return false
		}
		for _, adapter := range adapters {
			if adapter.FriendlyName() == name {
				found = &Adapter{luid: adapter.LUID, name: name}
				return true
			}
		}
		return false
	}

	if waitFor(look, timeout, watchInterfaces) {
		return found, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrNoAdapter, name)
}

func watchInterfaces(notify func()) (func(), error) {
	callback, err := winipcfg.RegisterInterfaceChangeCallback(
		func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) { notify() },
	)
	if err != nil {
		return nil, err
	}
	return func() { _ = callback.Unregister() }, nil
}

func watchAddresses(notify func()) (func(), error) {
	callback, err := winipcfg.RegisterUnicastAddressChangeCallback(
		func(winipcfg.MibNotificationType, *winipcfg.MibUnicastIPAddressRow) { notify() },
	)
	if err != nil {
		return nil, err
	}
	return func() { _ = callback.Unregister() }, nil
}

func (a *Adapter) Apply(plan Plan) error {
	metric := plan.Metric
	if metric == 0 {
		metric = defaultMetric
	}

	for _, family := range []winipcfg.AddressFamily{familyV4, familyV6} {
		addresses := prefixesOf(plan.Addresses, family)
		if len(addresses) == 0 {
			continue
		}
		if bound, err := a.bound(family); err != nil {
			return fmt.Errorf("family: %w", err)
		} else if !bound {
			continue
		}
		if err := a.luid.SetIPAddressesForFamily(family, addresses); err != nil {
			return fmt.Errorf("address: %w", err)
		}
		if err := a.setMTU(family, plan.MTU); err != nil {
			return fmt.Errorf("mtu: %w", err)
		}

		routes := make([]*winipcfg.RouteData, 0, len(plan.Routes))
		for _, destination := range prefixesOf(plan.Routes, family) {
			routes = append(routes, &winipcfg.RouteData{
				Destination: destination,
				NextHop:     unspecified(family),
				Metric:      metric,
			})
		}
		if err := a.luid.SetRoutesForFamily(family, routes); err != nil {
			return fmt.Errorf("routes: %w", err)
		}

		servers := addressesOf(plan.DNS, family)
		if len(servers) == 0 {
			continue
		}
		if err := a.luid.SetDNS(family, servers, nil); err != nil {
			return fmt.Errorf("dns: %w", err)
		}
	}
	return nil
}

// SetMTU resizes the adapter in every family it is bound in, for another server
// under a live session.
func (a *Adapter) SetMTU(mtu uint32) error {
	for _, family := range []winipcfg.AddressFamily{familyV4, familyV6} {
		if _, err := a.luid.IPInterface(family); err != nil {
			continue
		}
		if err := a.setMTU(family, mtu); err != nil {
			return fmt.Errorf("mtu: %w", err)
		}
	}
	return nil
}

func (a *Adapter) setMTU(family winipcfg.AddressFamily, mtu uint32) error {
	if mtu == 0 {
		return nil
	}
	row, err := a.luid.IPInterface(family)
	if err != nil {
		return err
	}
	row.NLMTU = mtu
	return row.Set()
}

// MTU is the size the adapter carries in the family of [six].
func (a *Adapter) MTU(six bool) (int, error) {
	family := familyV4
	if six {
		family = familyV6
	}
	row, err := a.luid.IPInterface(family)
	if err != nil {
		return 0, err
	}
	return int(row.NLMTU), nil
}

// InterfaceSizes are the sizes the families of [luid] carry, which automatic
// sizing sets apart.
func InterfaceSizes(luid uint64) Sizes {
	read := func(family winipcfg.AddressFamily) int {
		row, err := winipcfg.LUID(luid).IPInterface(family)
		if err != nil || row.NLMTU == math.MaxUint32 {
			return 0
		}
		return int(row.NLMTU)
	}
	return Sizes{IPv4: read(familyV4), IPv6: read(familyV6)}
}

// Readdress replaces the addresses and resolvers and leaves the routes, for another server under
// a live session. A family [addresses] lacks is emptied. An address both sides name stays, as a
// socket bound to it, the session's resolver among them, would not survive it going.
func (a *Adapter) Readdress(_ []netip.Prefix, addresses []netip.Prefix, dns []netip.Addr) error {
	addresses, err := keepBound(addresses, a.bound)
	if err != nil {
		return fmt.Errorf("family: %w", err)
	}
	owned, err := Addresses()
	if err != nil {
		return fmt.Errorf("address: %w", err)
	}
	clashing, missing, stale := readdressSteps(owned[uint64(a.luid)], addresses)
	for _, prefix := range clashing {
		if err := a.luid.DeleteIPAddress(prefix); err != nil {
			return fmt.Errorf("address %v: %w", prefix, err)
		}
	}
	for _, prefix := range missing {
		if err := a.luid.AddIPAddress(prefix); err != nil {
			return fmt.Errorf("address %v: %w", prefix, err)
		}
	}
	for _, prefix := range stale {
		if err := a.luid.DeleteIPAddress(prefix); err != nil {
			return fmt.Errorf("address %v: %w", prefix, err)
		}
	}
	return a.SetResolvers(dns)
}

// SetResolvers hands the adapter [dns] alone, for another server under a live
// session: a family [dns] lacks is emptied, and the addresses and routes stay.
func (a *Adapter) SetResolvers(dns []netip.Addr) error {
	for _, family := range []winipcfg.AddressFamily{familyV4, familyV6} {
		var err error
		if servers := addressesOf(dns, family); len(servers) > 0 {
			err = a.luid.SetDNS(family, servers, nil)
		} else {
			err = a.luid.FlushDNS(family)
		}
		if err != nil {
			return fmt.Errorf("dns: %w", err)
		}
	}
	return nil
}

// CarriesIPv6 answers whether Windows bound IPv6 on the adapter, which it does
// not where the family is switched off on the machine.
func (a *Adapter) CarriesIPv6() (bool, error) { return a.bound(familyV6) }

// bound answers whether [family] has an interface row on the adapter: without
// one Windows refuses the family's addresses and size. An adapter gone is an error.
func (a *Adapter) bound(family winipcfg.AddressFamily) (bool, error) {
	_, err := a.luid.IPInterface(family)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, windows.ERROR_NOT_FOUND) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, err
	}
	if _, err := a.luid.Interface(); err != nil {
		return false, err
	}
	return false, nil
}

// keepBound leaves out the addresses of a family [bound] denies, asking once per family.
func keepBound(
	addresses []netip.Prefix, bound func(winipcfg.AddressFamily) (bool, error),
) ([]netip.Prefix, error) {
	answers := map[winipcfg.AddressFamily]bool{}
	kept := make([]netip.Prefix, 0, len(addresses))
	for _, prefix := range addresses {
		family := familyOf(prefix.Addr())
		carried, asked := answers[family]
		if !asked {
			var err error
			if carried, err = bound(family); err != nil {
				return nil, err
			}
			answers[family] = carried
		}
		if carried {
			kept = append(kept, prefix)
		}
	}
	return kept, nil
}

// readdressSteps orders the move from the [standing] addresses to [wanted]. Those holding a wanted
// address under another prefix length go first, as Windows would not add it beside them,
// and the rest only after the missing are in.
func readdressSteps(standing, wanted []netip.Prefix) (clashing, missing, stale []netip.Prefix) {
	for _, prefix := range standing {
		switch {
		case slices.Contains(wanted, prefix):
		case slices.ContainsFunc(wanted, func(next netip.Prefix) bool { return next.Addr() == prefix.Addr() }):
			clashing = append(clashing, prefix)
		default:
			stale = append(stale, prefix)
		}
	}
	for _, prefix := range wanted {
		if !slices.Contains(standing, prefix) {
			missing = append(missing, prefix)
		}
	}
	return clashing, missing, stale
}

// Clear undoes Apply, attempting every step: the adapter may already be gone.
func (a *Adapter) Clear() {
	metRoutes.forget(a.luid)
	for _, family := range []winipcfg.AddressFamily{familyV4, familyV6} {
		_ = a.luid.FlushDNS(family)
		_ = a.luid.FlushRoutes(family)
		_ = a.luid.FlushIPAddresses(family)
	}
}

// LUID is for callers that add routes outside [Plan], such as the name observer.
func (a *Adapter) LUID() uint64 { return uint64(a.luid) }

// WaitForAddress waits until [address] is on the adapter and past duplicate
// address detection: a socket bound to a tentative address is refused as if it
// did not exist.
func (a *Adapter) WaitForAddress(address netip.Addr, timeout time.Duration) error {
	state := winipcfg.DadStateInvalid
	plumbed := func() bool {
		row, err := a.luid.IPAddress(address)
		if err != nil {
			return false
		}
		state = row.DadState
		return state == winipcfg.DadStatePreferred
	}

	if waitFor(plumbed, timeout, watchAddresses) {
		return nil
	}
	// The state tells an address that never arrived from one that stayed tentative.
	return fmt.Errorf("%w: %v on %s is %s",
		ErrNoAdapter, address, a.name, dadStateName(state))
}

// SetRoutes adds [prefixes] for a tunnel raised with `Table = off`, [metric] is zero where the
// tunnel is the default path. One by one, as SetRoutesForFamily would also drop the local route
// of the adapter's address and cut off the tunnel resolver.
func (a *Adapter) SetRoutes(
	prefixes []netip.Prefix, metric uint32, current func() bool,
) (int, error) {
	entries := make([]entry, 0, len(prefixes))
	for _, prefix := range prefixes {
		entries = append(entries, a.routeTo(prefix))
	}
	stood := map[entry]bool{}
	failed := map[entry]bool{}
	untried := 0
	laid, err := lay(a.tableOf(), entries, metric, current,
		func(item entry) { stood[item] = true },
		func(item entry, _ error) { failed[item] = true },
		func(entry) { untried++ },
	)
	metRoutes.note(a.luid, entries[:len(entries)-untried], stood, failed)
	return laid, err
}

// RemoveRoutes takes [prefixes] off the adapter, for a session whose sites
// change while it is up, and answers those that stayed. A route already gone is no failure,
// and one that stood before [Adapter.SetRoutes] laid it stays.
func (a *Adapter) RemoveRoutes(prefixes []netip.Prefix, _ uint32) (stayed []netip.Prefix, err error) {
	var failures []error
	var removed []netip.Prefix
	for _, prefix := range metRoutes.ours(a.luid, prefixes) {
		item := a.routeTo(prefix)
		if err := a.tableOf().remove(item); err != nil {
			stayed = append(stayed, prefix)
			if len(failures) < keptFailures {
				failures = append(failures, fmt.Errorf("route %v: %w", item.destination, err))
			}
			continue
		}
		removed = append(removed, prefix)
	}
	metRoutes.drop(a.luid, removed)
	return stayed, errors.Join(failures...)
}

func (a *Adapter) tableOf() routeTable {
	if a.table == nil {
		return systemTable{}
	}
	return a.table
}

// metRoutes are the routes [Adapter.SetRoutes] met on each adapter, by LUID:
// true for one that already stood, false for one it laid. A route it never
// met, the engine's own among them, comes off as asked.
var metRoutes = &adapterRoutes{met: map[winipcfg.LUID]map[netip.Prefix]bool{}}

type adapterRoutes struct {
	mutex sync.Mutex
	met   map[winipcfg.LUID]map[netip.Prefix]bool
}

// note records the [tried] entries of one lay. A route met before keeps its
// owner: one a retry finds standing was laid by the try before it.
func (r *adapterRoutes) note(luid winipcfg.LUID, tried []entry, stood, failed map[entry]bool) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	met := r.met[luid]
	if met == nil {
		met = map[netip.Prefix]bool{}
		r.met[luid] = met
	}
	for _, item := range tried {
		switch {
		case failed[item]:
		case stood[item]:
			if _, known := met[item.destination]; !known {
				met[item.destination] = true
			}
		default:
			met[item.destination] = false
		}
	}
}

// ours answers [prefixes] without those that stood before they were laid, and
// forgets those: their owner takes them back, not the caller.
func (r *adapterRoutes) ours(luid winipcfg.LUID, prefixes []netip.Prefix) []netip.Prefix {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	met := r.met[luid]
	kept := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if met[prefix.Masked()] {
			delete(met, prefix.Masked())
			continue
		}
		kept = append(kept, prefix)
	}
	return kept
}

func (r *adapterRoutes) drop(luid winipcfg.LUID, prefixes []netip.Prefix) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	for _, prefix := range prefixes {
		delete(r.met[luid], prefix.Masked())
	}
}

// ForgetRoutes drops what [Adapter.SetRoutes] met on [luid], for a session that
// ended: the next adapter under the same LUID stands on routes of its own.
func ForgetRoutes(luid uint64) { metRoutes.forget(winipcfg.LUID(luid)) }

func (r *adapterRoutes) forget(luid winipcfg.LUID) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	delete(r.met, luid)
}

// routeTo is the adapter's route to [prefix], the same entry for adding it
// and for taking it off.
func (a *Adapter) routeTo(prefix netip.Prefix) entry {
	return entry{
		destination: prefix.Masked(),
		luid:        a.luid,
		nextHop:     unspecified(familyOf(prefix.Addr())),
	}
}

type entry struct {
	destination netip.Prefix
	luid        winipcfg.LUID
	nextHop     netip.Addr
}

// lay adds [entries] one at a time and answers how many went in. [foreign] hears routes that
// already existed and are not ours to remove, [missed] those that did not go in, [unvisited]
// those an ended session left untried.
func lay(
	table routeTable, entries []entry, metric uint32, current func() bool,
	foreign func(entry), missed func(entry, error), unvisited func(entry),
) (int, error) {
	laid, untried, err := layEach(entries, current, func(item entry) error {
		err := table.add(item, metric)
		if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			foreign(item)
			return nil
		}
		if err != nil {
			missed(item, err)
			return fmt.Errorf("route %v: %w", item.destination, err)
		}
		return nil
	})
	for _, item := range untried {
		unvisited(item)
	}
	return laid, err
}

// AddressState names the adapter's view of an address in one word, for a failure's
// log line.
func (a *Adapter) AddressState(address netip.Addr) string {
	row, err := a.luid.IPAddress(address)
	if err != nil {
		return "absent"
	}
	return dadStateName(row.DadState)
}

func dadStateName(state winipcfg.DadState) string {
	switch state {
	case winipcfg.DadStateTentative:
		return "tentative"
	case winipcfg.DadStateDuplicate:
		return "duplicate"
	case winipcfg.DadStateDeprecated:
		return "deprecated"
	case winipcfg.DadStatePreferred:
		return "preferred"
	default:
		return "absent"
	}
}

func (a *Adapter) Counters() (Counters, error) { return LUIDCounters(uint64(a.luid)) }

// ReadsInterfaceCounters: [LUIDCounters] and [IndexCounters] answer here.
const ReadsInterfaceCounters = true

// ErrInterfaceGone is a reading of an interface the machine no longer has, as
// opposed to one that failed.
var ErrInterfaceGone = errors.New("the interface is gone")

// LUIDCounters reads any interface, ours or not.
func LUIDCounters(luid uint64) (Counters, error) {
	row, err := winipcfg.LUID(luid).Interface()
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return Counters{}, fmt.Errorf("%w: %w", ErrInterfaceGone, err)
	}
	if err != nil {
		return Counters{}, err
	}
	return Counters{
		ReceivedBytes:   row.InOctets,
		SentBytes:       row.OutOctets,
		ReceivedPackets: row.InUcastPkts + row.InNUcastPkts,
		SentPackets:     row.OutUcastPkts + row.OutNUcastPkts,
	}, nil
}

// IndexCounters reads the interface [InterfaceIndexFor] names.
func IndexCounters(index uint32) (Counters, error) {
	luid, err := winipcfg.LUIDFromIndex(index)
	if err != nil {
		return Counters{}, err
	}
	return LUIDCounters(uint64(luid))
}

// InterfaceIndexFor answers which interface reaches [address] now, before the tunnel exists the
// physical one. The zero address is refused, as Windows would answer with the default route's
// interface, which with a tunnel up is the tunnel.
func InterfaceIndexFor(address netip.Addr) (uint32, error) {
	if !address.IsValid() {
		return 0, errors.New("no address to find an interface for")
	}
	var sockaddr windows.Sockaddr
	if address.Is4() {
		sockaddr = &windows.SockaddrInet4{Addr: address.As4()}
	} else {
		sockaddr = &windows.SockaddrInet6{Addr: address.As16()}
	}
	var index uint32
	if err := windows.GetBestInterfaceEx(sockaddr, &index); err != nil {
		return 0, err
	}
	return index, nil
}

func prefixesOf(prefixes []netip.Prefix, family winipcfg.AddressFamily) []netip.Prefix {
	filtered := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if familyOf(prefix.Addr()) == family {
			filtered = append(filtered, prefix)
		}
	}
	return filtered
}

func addressesOf(addresses []netip.Addr, family winipcfg.AddressFamily) []netip.Addr {
	filtered := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		if familyOf(address) == family {
			filtered = append(filtered, address)
		}
	}
	return filtered
}

func familyOf(address netip.Addr) winipcfg.AddressFamily {
	if address.Is4() {
		return familyV4
	}
	return familyV6
}

func unspecified(family winipcfg.AddressFamily) netip.Addr {
	if family == familyV4 {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}
