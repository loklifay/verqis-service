package route

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"verqis-service/internal/logging"
)

// The tunnel's routes live in a table of their own, and two rules put every unmarked packet
// through it. Whatever carries [Mark], the engines' own sockets and the service's way past the
// tunnel, keeps to the main table. This is the arrangement of wg-quick.
const (
	Table = 22097
	Mark  = 0x5651

	// The suppressing rule comes first: what the main table knows more specifically than its default route stays there.
	suppressPriority = 5650
	tunnelPriority   = 5651

	// The split by application marks its programs' sockets: an excluded one keeps to the main table,
	// a chosen one sees the local network there and everything else in [ChosenTable].
	ExcludedMark = 0x5652

	// TunnelMark is on the service's own sockets that ask through the tunnel, routed as unmarked
	// ones are and told apart by the DNS guard, which lets them by.
	TunnelMark  = 0x5655
	ChosenMark  = 0x5653
	ChosenTable = 22098

	// BlockedMark is on the sockets of the programs kept off the network, the app block drops it on the way out.
	BlockedMark = 0x5656

	excludedPriority    = 5647
	chosenLocalPriority = 5648
	chosenPriority      = 5649

	// A connection that came in past the tunnel answers past it. Not [ExcludedMark], the kill switch permits that one inbound too.
	replyMark     = 0x5654
	replyPriority = 5646

	// Protocol is on every route and rule the service lays, and only what carries it is the
	// service's to take away, after a crash too. No RTPROT_* of the kernel's or of routing daemons uses the number.
	Protocol = 0x56
)

// ownPriorities are those of [rulesOf]: a rule there that is not the service's
// would have its traffic decided by the tunnel's.
var ownPriorities = []int{
	replyPriority, excludedPriority, chosenLocalPriority, chosenPriority, suppressPriority, tunnelPriority,
}

type Adapter struct {
	index int
	name  string
}

// Find waits for the interface named [name]. A TUN device is there as soon as it is opened.
func Find(name string, timeout time.Duration) (*Adapter, error) {
	var found *Adapter
	look := func() bool {
		link, err := netlink.LinkByName(name)
		if err != nil {
			return false
		}
		found = &Adapter{index: link.Attrs().Index, name: name}
		return true
	}
	if waitFor(look, timeout, watchLinks) {
		return found, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrNoAdapter, name)
}

// CarriesIPv6 answers whether the kernel takes IPv6 on [device]: a kernel booted
// without the family has no IPv6 configuration at all, and `disable_ipv6` refuses
// the family's address and routes on a device it covers.
func CarriesIPv6(device string) bool {
	for _, scope := range []string{device, "default"} {
		switch value, err := os.ReadFile(ipv6Settings + scope + "/disable_ipv6"); {
		case err == nil:
			return strings.TrimSpace(string(value)) != "1"
		case !errors.Is(err, fs.ErrNotExist):
			return true
		}
	}
	return false
}

// ipv6Settings is absent from a kernel booted without the family.
const ipv6Settings = "/proc/sys/net/ipv6/conf/"

// CarriesIPv6 reads the device's own setting, which exists only once the device does.
func (a *Adapter) CarriesIPv6() (bool, error) { return CarriesIPv6(a.name), nil }

func watchLinks(notify func()) (func(), error) {
	updates := make(chan netlink.LinkUpdate, 8)
	done := make(chan struct{})
	if err := netlink.LinkSubscribe(updates, done); err != nil {
		return nil, err
	}
	go func() {
		for range updates {
			notify()
		}
	}()
	return func() { close(done) }, nil
}

func watchAddresses(notify func()) (func(), error) {
	updates := make(chan netlink.AddrUpdate, 8)
	done := make(chan struct{})
	if err := netlink.AddrSubscribe(updates, done); err != nil {
		return nil, err
	}
	go func() {
		for range updates {
			notify()
		}
	}()
	return func() { close(done) }, nil
}

// Apply brings the interface up with its addresses, puts the routes into the
// tunnel's table, lays the rules that use it and hands the resolvers to the
// system. [Plan.Metric] orders routes inside the table only.
func (a *Adapter) Apply(plan Plan) error {
	if err := checkTables(); err != nil {
		return err
	}
	link, err := netlink.LinkByIndex(a.index)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("up: %w", err)
	}
	if err := replaceAddresses(link, plan.Addresses); err != nil {
		return err
	}
	if _, err := a.SetRoutes(plan.Routes, plan.Metric, nil); err != nil {
		return fmt.Errorf("routes: %w", err)
	}
	if err := layRules(); err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	if err := keepReplies(); err != nil {
		logging.Printf("connections from outside the tunnel will answer into it: %v", err)
	}
	if len(plan.DNS) > 0 {
		if err := setLinkDNS(a.index, plan.DNS); err != nil {
			return fmt.Errorf("dns: %w", err)
		}
	}
	adapterDNSMutex.Lock()
	adapterDNS[a.index] = len(plan.DNS) > 0
	adapterDNSMutex.Unlock()
	standingMutex.Lock()
	if standing[a.index] == nil {
		standing[a.index] = map[laidKey]netlink.Route{}
	}
	standingMutex.Unlock()
	return nil
}

// standing are the adapters applied and not yet cleared, by index, with the routes each laid.
// Two stand while a session moves to the other engine and the last to go takes the shared rules and routes.
// A route one replaced of the other's goes back to the other when the first goes.
var (
	standing      = map[int]map[laidKey]netlink.Route{}
	standingMutex sync.Mutex
)

type laidKey struct {
	table, metric int
	destination   string
}

func keyOf(route *netlink.Route) laidKey {
	return laidKey{table: route.Table, metric: route.Priority, destination: route.Dst.String()}
}

// noteLaid records [routes] as [index]'s, laid or not.
func noteLaid(index int, routes []*netlink.Route) {
	standingMutex.Lock()
	defer standingMutex.Unlock()
	laid := standing[index]
	if laid == nil {
		laid = map[laidKey]netlink.Route{}
		standing[index] = laid
	}
	for _, route := range routes {
		laid[keyOf(route)] = *route
	}
}

func noteRemoved(index int, routes []*netlink.Route) {
	standingMutex.Lock()
	defer standingMutex.Unlock()
	for _, route := range routes {
		delete(standing[index], keyOf(route))
	}
}

// Readdress replaces [previous] with [addresses] and hands the system [dns], leaving the routes,
// for another server under a live session. The new addresses go in first.
func (a *Adapter) Readdress(previous, addresses []netip.Prefix, dns []netip.Addr) error {
	link, err := netlink.LinkByIndex(a.index)
	if err != nil {
		return err
	}
	if err := replaceAddresses(link, addresses); err != nil {
		return err
	}
	for _, prefix := range previous {
		if slices.Contains(addresses, prefix) {
			continue
		}
		// Absent is gone already, undoing a change that failed halfway names addresses that never went on.
		err := netlink.AddrDel(link, &netlink.Addr{IPNet: ipNetOf(prefix)})
		if err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			return fmt.Errorf("address %v: %w", prefix, err)
		}
	}
	return a.SetResolvers(dns)
}

// SetResolvers hands the system [dns] alone, for another server under a live
// session. None gives the link back its own.
func (a *Adapter) SetResolvers(dns []netip.Addr) error {
	if len(dns) > 0 {
		if err := setLinkDNS(a.index, dns); err != nil {
			return fmt.Errorf("dns: %w", err)
		}
	} else {
		revertLinkDNS(a.index)
	}
	adapterDNSMutex.Lock()
	adapterDNS[a.index] = len(dns) > 0
	adapterDNSMutex.Unlock()
	return nil
}

// replaceAddresses puts [addresses] on [link] without duplicate detection, as on a point-to-point
// device the address would stay tentative for a second and the resolver could not bind to it.
func replaceAddresses(link netlink.Link, addresses []netip.Prefix) error {
	for _, prefix := range addresses {
		address := &netlink.Addr{IPNet: ipNetOf(prefix)}
		if prefix.Addr().Is6() {
			address.Flags = unix.IFA_F_NODAD
		}
		if err := netlink.AddrReplace(link, address); err != nil {
			return fmt.Errorf("address %v: %w", prefix, err)
		}
	}
	return nil
}

// SetMTU resizes the interface, for another server under a live session. The engine hears it from netlink.
func (a *Adapter) SetMTU(mtu uint32) error {
	link, err := netlink.LinkByIndex(a.index)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetMTU(link, int(mtu)); err != nil {
		return fmt.Errorf("mtu: %w", err)
	}
	return nil
}

// MTU is the size of the interface, which bounds both families.
func (a *Adapter) MTU(bool) (int, error) {
	link, err := netlink.LinkByIndex(a.index)
	if err != nil {
		return 0, err
	}
	return link.Attrs().MTU, nil
}

// InterfaceSizes are the size of the interface numbered [index], which both
// families share.
func InterfaceSizes(index uint64) Sizes {
	if index == 0 {
		return Sizes{}
	}
	link, err := netlink.LinkByIndex(int(index))
	if err != nil {
		return Sizes{}
	}
	return Sizes{IPv4: link.Attrs().MTU}
}

// adapterDNS remembers which interfaces were handed resolvers, for WaitForDNS.
var (
	adapterDNS      = map[int]bool{}
	adapterDNSMutex sync.Mutex
)

// Clear undoes Apply, attempting every step: the device may already be gone and
// take its addresses with it.
func (a *Adapter) Clear() {
	revertLinkDNS(a.index)
	standingMutex.Lock()
	mine := standing[a.index]
	delete(standing, a.index)
	var others []*netlink.Route
	for _, laid := range standing {
		for _, route := range laid {
			others = append(others, &route)
		}
	}
	alone := len(standing) == 0
	standingMutex.Unlock()
	if alone {
		removeReplies()
		removeRules()
		flushTable()
	} else {
		removeLinkRoutes(a.index)
		removeRefusals(mine)
		if _, err := lay(others, nil); err != nil {
			logging.Printf("the routes of the tunnel left standing did not all come back: %v", err)
		}
	}
	adapterDNSMutex.Lock()
	delete(adapterDNS, a.index)
	adapterDNSMutex.Unlock()
}

// LUID is the interface index: Linux has no other stable name for it.
func (a *Adapter) LUID() uint64 { return uint64(a.index) }

// WaitForAddress waits until [address] is on the interface and no longer
// tentative: a socket bound to a tentative address is refused.
func (a *Adapter) WaitForAddress(address netip.Addr, timeout time.Duration) error {
	state := "absent"
	plumbed := func() bool {
		state = a.AddressState(address)
		return state == "preferred"
	}
	if waitFor(plumbed, timeout, watchAddresses) {
		return nil
	}
	return fmt.Errorf("%w: %v on %s is %s", ErrNoAdapter, address, a.name, state)
}

// WaitForDNS answers at once: [Apply] hands the resolvers over before it returns.
func (a *Adapter) WaitForDNS(time.Duration) error {
	adapterDNSMutex.Lock()
	defer adapterDNSMutex.Unlock()
	if !adapterDNS[a.index] {
		return fmt.Errorf("no resolver on %s", a.name)
	}
	return nil
}

// AddressState names the interface's view of an address in one word, for a
// failure's log line.
func (a *Adapter) AddressState(address netip.Addr) string {
	link, err := netlink.LinkByIndex(a.index)
	if err != nil {
		return "absent"
	}
	addresses, err := addrList(link, familyOf(address))
	if err != nil {
		return "absent"
	}
	for _, candidate := range addresses {
		found, ok := netip.AddrFromSlice(candidate.IP)
		if !ok || found.Unmap() != address {
			continue
		}
		switch {
		case candidate.Flags&unix.IFA_F_DADFAILED != 0:
			return "duplicate"
		case candidate.Flags&unix.IFA_F_TENTATIVE != 0:
			return "tentative"
		case candidate.Flags&unix.IFA_F_DEPRECATED != 0:
			return "deprecated"
		default:
			return "preferred"
		}
	}
	return "absent"
}

// SetRoutes puts [prefixes] into the tunnel's table through this interface. A default route at
// [FallbackMetric] is the chosen programs' alone and goes into theirs, as every unmarked packet
// looks the tunnel's table up first.
func (a *Adapter) SetRoutes(prefixes []netip.Prefix, metric uint32, current func() bool) (int, error) {
	routes := make([]*netlink.Route, 0, len(prefixes))
	carriesIPv6 := CarriesIPv6(a.name)
	for _, prefix := range routable(prefixes) {
		routes = append(routes, a.routeTo(prefix, metric, carriesIPv6))
	}
	noteLaid(a.index, routes)
	return lay(routes, current)
}

// ForgetRoutes has nothing to drop: the routes carry [Protocol], so none of
// another's is ever taken for the tunnel's.
func ForgetRoutes(uint64) {}

// RemoveRoutes takes [prefixes] laid at [metric] off the adapter, for a session
// whose sites change while it is up, and answers those that stayed. A route already gone is no failure.
func (a *Adapter) RemoveRoutes(prefixes []netip.Prefix, metric uint32) (stayed []netip.Prefix, err error) {
	var failures []error
	carriesIPv6 := CarriesIPv6(a.name)
	for _, prefix := range routable(prefixes) {
		route := a.routeTo(prefix, metric, carriesIPv6)
		noteRemoved(a.index, []*netlink.Route{route})
		err := netlink.RouteDel(route)
		if err != nil && !errors.Is(err, unix.ESRCH) {
			stayed = append(stayed, prefix)
			if len(failures) < keptFailures {
				failures = append(failures, fmt.Errorf("route %v: %w", prefix, err))
			}
		}
	}
	return stayed, errors.Join(failures...)
}

// routable leaves out IPv6 on a kernel without the family, which has no table for it.
func routable(prefixes []netip.Prefix) []netip.Prefix {
	if _, err := os.Stat(ipv6Settings); !errors.Is(err, fs.ErrNotExist) {
		return prefixes
	}
	return slices.DeleteFunc(slices.Clone(prefixes), func(prefix netip.Prefix) bool { return prefix.Addr().Is6() })
}

// routeTo refuses IPv6 on a device that carries none, so it cannot leave by the network under the tunnel.
func (a *Adapter) routeTo(prefix netip.Prefix, metric uint32, carriesIPv6 bool) *netlink.Route {
	table := Table
	if metric == FallbackMetric && prefix.Bits() == 0 {
		table = ChosenTable
	}
	if prefix.Addr().Is6() && !carriesIPv6 {
		return &netlink.Route{
			Dst:      ipNetOf(prefix.Masked()),
			Table:    table,
			Priority: int(metric),
			Type:     unix.RTN_UNREACHABLE,
			Protocol: Protocol,
		}
	}
	return &netlink.Route{
		LinkIndex: a.index,
		Dst:       ipNetOf(prefix.Masked()),
		Table:     table,
		Priority:  int(metric),
		Scope:     netlink.SCOPE_LINK,
		Protocol:  Protocol,
	}
}

// lay replaces [routes] one at a time and answers how many went in.
func lay(routes []*netlink.Route, current func() bool) (int, error) {
	laid, _, err := layEach(routes, current, func(item *netlink.Route) error {
		if err := netlink.RouteReplace(item); err != nil {
			return fmt.Errorf("route %v: %w", item.Dst, err)
		}
		return nil
	})
	return laid, err
}

// ErrInterfaceGone is a reading of an interface the machine no longer has, as
// opposed to one that failed.
var ErrInterfaceGone = errors.New("the interface is gone")

func (a *Adapter) Counters() (Counters, error) {
	link, err := netlink.LinkByIndex(a.index)
	if _, gone := errors.AsType[netlink.LinkNotFoundError](err); gone {
		return Counters{}, fmt.Errorf("%w: %w", ErrInterfaceGone, err)
	}
	if err != nil {
		return Counters{}, err
	}
	statistics := link.Attrs().Statistics
	if statistics == nil {
		return Counters{}, fmt.Errorf("%s reports no counters", a.name)
	}
	return Counters{
		ReceivedBytes:   statistics.RxBytes,
		SentBytes:       statistics.TxBytes,
		ReceivedPackets: statistics.RxPackets,
		SentPackets:     statistics.TxPackets,
	}, nil
}

// InterfaceIndexFor answers which interface reaches [address] past the tunnel,
// as a marked socket would leave.
func InterfaceIndexFor(address netip.Addr) (uint32, error) {
	if !address.IsValid() {
		return 0, errors.New("no address to find an interface for")
	}
	routes, err := netlink.RouteGetWithOptions(net.IP(address.AsSlice()), &netlink.RouteGetOptions{Mark: Mark})
	if err != nil {
		return 0, err
	}
	if len(routes) == 0 || routes[0].LinkIndex == 0 {
		return 0, fmt.Errorf("nothing reaches %v", address)
	}
	return uint32(routes[0].LinkIndex), nil
}

// checkTables refuses tables or rule priorities another program holds. The
// service's own, left by a crash or by the other engine of a switch, are no
// hindrance.
func checkTables() error {
	for _, table := range []int{Table, ChosenTable} {
		routes, err := tableRoutes(netlink.FAMILY_ALL, table)
		if err != nil {
			return fmt.Errorf("table %d: %w", table, err)
		}
		for _, route := range routes {
			if route.Protocol != Protocol {
				return fmt.Errorf("%w: table %d holds a route of protocol %d", ErrTablesTaken, table, route.Protocol)
			}
		}
	}
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := netlink.RuleList(family)
		if family == netlink.FAMILY_V6 && errors.Is(err, unix.EAFNOSUPPORT) {
			continue
		}
		if err != nil {
			return fmt.Errorf("rules: %w", err)
		}
		for _, rule := range rules {
			if rule.Protocol != Protocol && slices.Contains(ownPriorities, rule.Priority) {
				return fmt.Errorf("%w: a rule of protocol %d at priority %d", ErrTablesTaken, rule.Protocol, rule.Priority)
			}
		}
	}
	return nil
}

// layRules puts the rules in for both families, a kernel without IPv6 takes the IPv4 pair alone.
// A rule already there is the service's own, [checkTables] let no other by.
func layRules() error {
	var failures []error
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		for _, rule := range rulesOf(family) {
			err := netlink.RuleAdd(rule)
			if err == nil || errors.Is(err, unix.EEXIST) {
				continue
			}
			if family == netlink.FAMILY_V6 && errors.Is(err, unix.EAFNOSUPPORT) {
				break
			}
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func removeRules() {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		for _, rule := range rulesOf(family) {
			// Deleted until gone: a crashed session may have left one twice.
			for netlink.RuleDel(rule) == nil {
			}
		}
	}
}

func rulesOf(family int) []*netlink.Rule {
	suppress := netlink.NewRule()
	suppress.Family = family
	suppress.Priority = suppressPriority
	suppress.Table = unix.RT_TABLE_MAIN
	suppress.SuppressPrefixlen = 0

	tunnel := netlink.NewRule()
	tunnel.Family = family
	tunnel.Priority = tunnelPriority
	tunnel.Table = Table
	tunnel.Mark = Mark
	tunnel.Invert = true

	excluded := netlink.NewRule()
	excluded.Family = family
	excluded.Priority = excludedPriority
	excluded.Table = unix.RT_TABLE_MAIN
	excluded.Mark = ExcludedMark

	chosenLocal := netlink.NewRule()
	chosenLocal.Family = family
	chosenLocal.Priority = chosenLocalPriority
	chosenLocal.Table = unix.RT_TABLE_MAIN
	chosenLocal.Mark = ChosenMark
	chosenLocal.SuppressPrefixlen = 0

	chosen := netlink.NewRule()
	chosen.Family = family
	chosen.Priority = chosenPriority
	chosen.Table = ChosenTable
	chosen.Mark = ChosenMark

	reply := netlink.NewRule()
	reply.Family = family
	reply.Priority = replyPriority
	reply.Table = unix.RT_TABLE_MAIN
	reply.Mark = replyMark

	rules := []*netlink.Rule{suppress, tunnel, excluded, chosenLocal, chosen, reply}
	for _, rule := range rules {
		rule.Protocol = Protocol
	}
	return rules
}

// flushTable takes the service's routes out of the tunnel's tables, the throw
// routes past it included.
func flushTable() {
	for _, table := range []int{Table, ChosenTable} {
		routes, err := tableRoutes(netlink.FAMILY_ALL, table)
		if err != nil {
			continue
		}
		for index := range routes {
			if routes[index].Protocol == Protocol {
				_ = netlink.RouteDel(&routes[index])
			}
		}
	}
}

// removeLinkRoutes takes the routes through [index] out of the tunnel's tables
// and leaves the other adapter's.
func removeLinkRoutes(index int) {
	for _, table := range []int{Table, ChosenTable} {
		routes, err := tableRoutes(netlink.FAMILY_ALL, table)
		if err != nil {
			continue
		}
		for position := range routes {
			if routes[position].LinkIndex == index && routes[position].Protocol == Protocol {
				_ = netlink.RouteDel(&routes[position])
			}
		}
	}
}

// removeRefusals takes away the routes of [laid] that go through no device, which
// [removeLinkRoutes] cannot tell for this adapter's.
func removeRefusals(laid map[laidKey]netlink.Route) {
	for _, route := range laid {
		if route.Type == unix.RTN_UNREACHABLE {
			_ = netlink.RouteDel(&route)
		}
	}
}

// Leftover takes away what a session that ended without its service left: the rules and the
// routes, which would route traffic into a device that is gone. Another program's stay.
func Leftover() {
	removeReplies()
	removeRules()
	flushTable()
}

func ipNetOf(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP:   net.IP(prefix.Addr().AsSlice()),
		Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()),
	}
}

func prefixOf(network *net.IPNet, family int) netip.Prefix {
	if network == nil {
		if family == netlink.FAMILY_V6 {
			return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		}
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	}
	address, ok := netip.AddrFromSlice(network.IP)
	if !ok {
		return netip.Prefix{}
	}
	bits, _ := network.Mask.Size()
	return netip.PrefixFrom(address.Unmap(), bits)
}

func familyOf(address netip.Addr) int {
	if address.Is4() {
		return netlink.FAMILY_V4
	}
	return netlink.FAMILY_V6
}

// IndexCounters and LUIDCounters are Windows alone: the traffic past the tunnel is
// estimated only there.
const ReadsInterfaceCounters = false

func IndexCounters(uint32) (Counters, error) { return Counters{}, errors.ErrUnsupported }

func LUIDCounters(uint64) (Counters, error) { return Counters{}, errors.ErrUnsupported }
