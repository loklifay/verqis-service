package route

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestNameserversAreReadLikeTheResolver(t *testing.T) {
	got := nameserversOf("# comment\nsearch lan\nnameserver 192.0.2.1\nnameserver fe80::1%eth0\nnameserver nonsense\noptions edns0\n")
	want := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("fe80::1")}
	if !slices.Equal(got, want) {
		t.Errorf("read %v, want %v", got, want)
	}
}

// pointResolvConfAt moves the files into a directory of the test's own.
func pointResolvConfAt(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	previous, previousBackup, previousRecord := ResolvConf, ResolvConfBackup, ResolvconfRecordFile
	ResolvConf = filepath.Join(directory, "resolv.conf")
	ResolvConfBackup = filepath.Join(directory, "state", "resolv.conf.saved")
	ResolvconfRecordFile = filepath.Join(directory, "state", "resolvconf.record")
	t.Cleanup(func() {
		ResolvConf, ResolvConfBackup, ResolvconfRecordFile = previous, previousBackup, previousRecord
	})
	return directory
}

func TestAReplacedFileComesBackAsItWas(t *testing.T) {
	pointResolvConfAt(t)
	original := "nameserver 192.0.2.1\n"
	if err := os.WriteFile(ResolvConf, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := replaceResolvConf([]netip.Addr{netip.MustParseAddr("10.8.0.1")}); err != nil {
		t.Fatalf("not replaced: %v", err)
	}
	if got := nameserversIn(ResolvConf); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("10.8.0.1")}) {
		t.Errorf("the tunnel's file names %v", got)
	}
	if got := machineNameservers(); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.0.2.1")}) {
		t.Errorf("the machine's own servers read %v while replaced", got)
	}

	// A second session must not save the tunnel's file over the original.
	if err := replaceResolvConf([]netip.Addr{netip.MustParseAddr("10.9.0.1")}); err != nil {
		t.Fatal(err)
	}
	if err := RestoreResolvConf(); err != nil {
		t.Fatalf("not restored: %v", err)
	}
	if content, _ := os.ReadFile(ResolvConf); string(content) != original {
		t.Errorf("came back as %q", content)
	}
	if _, err := os.Stat(ResolvConfBackup); !os.IsNotExist(err) {
		t.Errorf("the saved copy stayed: %v", err)
	}
}

func TestAResolvedThatFailedIsAnsweredForByAFileNamingOthers(t *testing.T) {
	failure := errors.New("the bus did not answer in time")
	for _, c := range []struct {
		name    string
		file    string
		running bool
		failure error
		want    []netip.Addr
		unread  bool
	}{
		{"the stub alone", "nameserver 127.0.0.53\n", true, failure, nil, true},
		{"the stub alone, resolved not known to run", "nameserver 127.0.0.53\n", false, failure, nil, true},
		{"no server at all", "", true, failure, nil, true},
		{"another server", "nameserver 192.0.2.1\n", true, failure, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, false},
		{"no server and no resolved", "", false, nil, nil, false},
		{"no server and no bus", "", false, failure, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			pointResolvConfAt(t)
			if err := os.WriteFile(ResolvConf, []byte(c.file), 0o644); err != nil {
				t.Fatal(err)
			}

			found, err := resolversOfFile(c.running, c.failure)

			if c.unread != errors.Is(err, failure) || !c.unread && err != nil {
				t.Fatalf("answered %v, want the failure told: %v", err, c.unread)
			}
			if !slices.Equal(found[0], c.want) {
				t.Errorf("named %v, want %v", found[0], c.want)
			}
		})
	}
}

func TestALinkComesBackAsALink(t *testing.T) {
	directory := pointResolvConfAt(t)
	target := filepath.Join(directory, "managed.conf")
	if err := os.WriteFile(target, []byte("nameserver 192.0.2.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, ResolvConf); err != nil {
		t.Fatal(err)
	}

	if err := replaceResolvConf([]netip.Addr{netip.MustParseAddr("10.8.0.1")}); err != nil {
		t.Fatal(err)
	}
	if content, _ := os.ReadFile(target); string(content) != "nameserver 192.0.2.53\n" {
		t.Errorf("the link's target was written through: %q", content)
	}
	if err := RestoreResolvConf(); err != nil {
		t.Fatal(err)
	}
	if link, err := os.Readlink(ResolvConf); err != nil || link != target {
		t.Errorf("came back as %q, %v", link, err)
	}
}

func TestRestoringWithNothingSavedDoesNothing(t *testing.T) {
	pointResolvConfAt(t)
	if err := RestoreResolvConf(); err != nil {
		t.Errorf("restored nothing with %v", err)
	}
}

func TestAnInterruptedDumpIsReadAgain(t *testing.T) {
	calls := 0
	rows, err := consistent(func() ([]int, error) {
		calls++
		if calls < 3 {
			return nil, netlink.ErrDumpInterrupted
		}
		return []int{1}, nil
	})
	if err != nil || calls != 3 || !slices.Equal(rows, []int{1}) {
		t.Errorf("read %v with %v after %d calls", rows, err, calls)
	}
}

func TestADumpInterruptedEveryTimeGivesUp(t *testing.T) {
	calls := 0
	_, err := consistent(func() ([]int, error) {
		calls++
		return nil, netlink.ErrDumpInterrupted
	})
	if !errors.Is(err, netlink.ErrDumpInterrupted) || calls != dumpAttempts {
		t.Errorf("gave up with %v after %d calls", err, calls)
	}
}

func TestABypassWithoutAWayOutIsStrandedUnlessLocal(t *testing.T) {
	physical := Physical{V4: Gateway{LUID: 2, Index: 2}}
	routes, stranded := planBypass(physical, []netip.Prefix{
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("fe80::/10"),
	})
	if len(routes) != 1 || routes[0].Type != unix.RTN_THROW || routes[0].Table != Table {
		t.Errorf("planned %v", routes)
	}
	if len(stranded) != 1 || stranded[0] != netip.MustParsePrefix("2001:db8::/32") {
		t.Errorf("stranded %v, want the IPv6 public prefix alone", stranded)
	}
}

func TestOnlyWhatTheNewBypassDropsIsStale(t *testing.T) {
	kept := throwRoute(netip.MustParsePrefix("198.51.100.0/24"))
	dropped := throwRoute(netip.MustParsePrefix("203.0.113.0/24"))
	wanted := []*netlink.Route{
		throwRoute(netip.MustParsePrefix("198.51.100.0/24")),
		throwRoute(netip.MustParsePrefix("192.0.2.0/24")),
	}

	stale := staleRoutes([]*netlink.Route{kept, dropped}, wanted)
	if len(stale) != 1 || stale[0] != dropped {
		t.Errorf("stale %v, want the range the new set dropped alone", stale)
	}
}

// dummy gives a test an interface to configure inside the container's own
// network namespace. Without the right to make one the test is skipped.
func dummy(t *testing.T) *Adapter {
	t.Helper()
	return dummyNamed(t, "verqistest0")
}

func dummyNamed(t *testing.T, name string) *Adapter {
	t.Helper()
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Skipf("no interface to configure: %v", err)
	}
	t.Cleanup(func() {
		Leftover()
		_ = netlink.LinkDel(link)
	})
	adapter, err := Find(name, 0)
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

func TestApplyPutsTheRoutesInTheTunnelTableBehindTheRules(t *testing.T) {
	adapter := dummy(t)
	err := adapter.Apply(Plan{
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.8.1.2/32")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
	})
	if err != nil {
		t.Fatalf("not applied: %v", err)
	}

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: Table}, netlink.RT_FILTER_TABLE)
	if err != nil || len(routes) != 1 || routes[0].LinkIndex != int(adapter.LUID()) {
		t.Errorf("the tunnel table holds %v, %v", routes, err)
	}
	rules, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	var suppressing, marking bool
	for _, rule := range rules {
		suppressing = suppressing || (rule.Priority == suppressPriority && rule.SuppressPrefixlen == 0)
		marking = marking || (rule.Priority == tunnelPriority && rule.Table == Table && rule.Invert && rule.Mark == Mark)
	}
	if !suppressing || !marking {
		t.Errorf("the rules are %v", rules)
	}
	if state := adapter.AddressState(netip.MustParseAddr("10.8.1.2")); state != "preferred" {
		t.Errorf("the address is %s", state)
	}

	adapter.Clear()
	routes, _ = netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: Table}, netlink.RT_FILTER_TABLE)
	rules, _ = netlink.RuleList(netlink.FAMILY_V4)
	if len(routes) != 0 || slices.ContainsFunc(rules, func(rule netlink.Rule) bool {
		return rule.Priority == suppressPriority || rule.Priority == tunnelPriority
	}) {
		t.Errorf("cleared and still %v, %v", routes, rules)
	}
}

// keepIPv6Off is what a machine does with `default.disable_ipv6`, whose other interfaces keep the family.
func keepIPv6Off(t *testing.T, device string) {
	t.Helper()
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+device+"/disable_ipv6", []byte("1"), 0o644); err != nil {
		t.Skipf("no IPv6 to keep off: %v", err)
	}
}

func TestAnAdapterWithoutIPv6RefusesItInsteadOfLettingItPast(t *testing.T) {
	adapter := dummy(t)
	defer adapter.Clear()
	keepIPv6Off(t, "verqistest0")
	if err := adapter.Apply(Plan{Addresses: []netip.Prefix{netip.MustParsePrefix("10.8.1.2/32")}}); err != nil {
		t.Fatalf("not applied: %v", err)
	}
	everything := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	refusals := func() int {
		routes, _ := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: Table}, netlink.RT_FILTER_TABLE)
		return len(slices.DeleteFunc(routes, func(entry netlink.Route) bool { return entry.Type != unix.RTN_UNREACHABLE }))
	}

	if laid, err := adapter.SetRoutes(everything, 0, nil); err != nil || laid != 2 {
		t.Fatalf("%d of 2 routes went in: %v", laid, err)
	}
	if refusals() != 1 {
		t.Error("IPv6 is left to the network under the tunnel")
	}

	if stayed, err := adapter.RemoveRoutes(everything, 0); err != nil || len(stayed) != 0 || refusals() != 0 {
		t.Errorf("%v stayed, %d refusals: %v", stayed, refusals(), err)
	}
}

func TestTheRefusalsOfAnAdapterGoWithIt(t *testing.T) {
	staying, leaving := dummyNamed(t, "verqistest0"), dummyNamed(t, "verqistest1")
	defer staying.Clear()
	keepIPv6Off(t, "verqistest1")
	for _, applied := range []struct {
		adapter *Adapter
		route   string
	}{{staying, "10.0.0.0/8"}, {leaving, "2000::/3"}} {
		if err := applied.adapter.Apply(Plan{Routes: []netip.Prefix{netip.MustParsePrefix(applied.route)}}); err != nil {
			t.Fatalf("not applied: %v", err)
		}
	}

	leaving.Clear()

	routes, _ := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: Table}, netlink.RT_FILTER_TABLE)
	if len(routes) != 0 {
		t.Errorf("the adapter that went left %v", routes)
	}
}

func TestTheAdapterLeftStandingKeepsItsRoutesAndTheRules(t *testing.T) {
	staying, leaving := dummyNamed(t, "verqistest0"), dummyNamed(t, "verqistest1")
	// The same prefix at the same metric: the second replaces the first's.
	for _, adapter := range []*Adapter{staying, leaving} {
		if err := adapter.Apply(Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}); err != nil {
			t.Fatalf("not applied: %v", err)
		}
	}
	tunnelRules := func() int {
		rules, _ := netlink.RuleList(netlink.FAMILY_V4)
		return len(slices.DeleteFunc(rules, func(rule netlink.Rule) bool { return rule.Priority != tunnelPriority }))
	}

	leaving.Clear()
	routes, _ := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: Table}, netlink.RT_FILTER_TABLE)
	if len(routes) != 1 || routes[0].LinkIndex != int(staying.LUID()) {
		t.Errorf("the tunnel table holds %v, want the staying adapter's route alone", routes)
	}
	if tunnelRules() == 0 {
		t.Error("the rules went with the first adapter")
	}

	staying.Clear()
	routes, _ = netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: Table}, netlink.RT_FILTER_TABLE)
	if len(routes) != 0 || tunnelRules() != 0 {
		t.Errorf("the last adapter left %v and %d rules", routes, tunnelRules())
	}
}

func TestAnotherProgramsRouteInTheTunnelTableRefusesTheStartAndStays(t *testing.T) {
	adapter := dummy(t)
	foreign := &netlink.Route{
		Dst:      ipNetOf(netip.MustParsePrefix("192.0.2.0/24")),
		Table:    Table,
		Type:     unix.RTN_THROW,
		Protocol: unix.RTPROT_STATIC,
	}
	if err := netlink.RouteAdd(foreign); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.RouteDel(foreign) })

	err := adapter.Apply(Plan{Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}})
	if !errors.Is(err, ErrTablesTaken) {
		t.Fatalf("applied over another program's route: %v", err)
	}
	adapter.Clear()
	Leftover()
	routes, _ := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: Table}, netlink.RT_FILTER_TABLE)
	if len(routes) != 1 || routes[0].Protocol != unix.RTPROT_STATIC {
		t.Errorf("the tunnel table holds %v, want the other program's route alone", routes)
	}
}

func TestAnotherProgramsRuleAtTheTunnelsPriorityRefusesTheStartAndStays(t *testing.T) {
	adapter := dummy(t)
	// The service's own rule in all but the protocol: what tells them apart.
	foreign := rulesOf(netlink.FAMILY_V4)[1]
	foreign.Protocol = unix.RTPROT_BOOT
	if err := netlink.RuleAdd(foreign); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.RuleDel(foreign) })

	if err := adapter.Apply(Plan{}); !errors.Is(err, ErrTablesTaken) {
		t.Fatalf("applied beside another program's rule: %v", err)
	}
	adapter.Clear()
	Leftover()
	rules, _ := netlink.RuleList(netlink.FAMILY_V4)
	if !slices.ContainsFunc(rules, func(rule netlink.Rule) bool {
		return rule.Priority == foreign.Priority && rule.Protocol == unix.RTPROT_BOOT
	}) {
		t.Errorf("the other program's rule was taken away: %v", rules)
	}
}

func TestWhatACrashedSessionLeftIsNoHindrance(t *testing.T) {
	crashed := dummyNamed(t, "verqistest0")
	if err := crashed.Apply(Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	standingMutex.Lock()
	clear(standing)
	standingMutex.Unlock()

	if err := dummyNamed(t, "verqistest1").Apply(Plan{}); err != nil {
		t.Errorf("the service's own routes and rules refused the start: %v", err)
	}
}

func TestTheTunnelLeftStandingWritesItsResolversBack(t *testing.T) {
	pointResolvConfAt(t)
	original := "nameserver 192.0.2.1\n"
	if err := os.WriteFile(ResolvConf, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	if resolvedInCharge() || resolvconfInCharge() {
		t.Skip("the machine's resolvers are not the file here")
	}
	running, joining := []netip.Addr{netip.MustParseAddr("10.8.1.1")}, []netip.Addr{netip.MustParseAddr("10.9.0.1")}
	if err := setLinkDNS(901, running); err != nil {
		t.Fatal(err)
	}
	if err := setLinkDNS(902, joining); err != nil {
		t.Fatal(err)
	}

	revertLinkDNS(902)
	if got := nameserversIn(ResolvConf); !slices.Equal(got, running) {
		t.Errorf("with the joining tunnel gone the file names %v, want the running one's", got)
	}
	revertLinkDNS(901)
	if content, _ := os.ReadFile(ResolvConf); string(content) != original {
		t.Errorf("with both gone the file came back as %q", content)
	}
}

// Undoing a server change that failed before the new address went on takes
// away nothing that is not there and puts the running address back.
func TestUndoingAChangeThatFailedEarlyPutsTheAddressBack(t *testing.T) {
	adapter := dummy(t)
	running := []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32")}
	never := []netip.Prefix{netip.MustParsePrefix("10.67.0.2/32")}
	if err := adapter.Readdress(nil, running, nil); err != nil {
		t.Fatal(err)
	}

	if err := adapter.Readdress(never, running, nil); err != nil {
		t.Fatalf("undoing failed: %v", err)
	}
	link, err := netlink.LinkByIndex(adapter.index)
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	if len(addresses) != 1 || addresses[0].IPNet.String() != running[0].String() {
		t.Errorf("the interface holds %v, want %v", addresses, running)
	}
}

func TestAFallbackDefaultRouteIsTheChosenProgramsAlone(t *testing.T) {
	adapter := dummy(t)
	err := adapter.Apply(Plan{
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.8.1.2/32")},
		Routes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("198.51.100.0/24"),
		},
		Metric: FallbackMetric,
	})
	if err != nil {
		t.Fatalf("not applied: %v", err)
	}

	destinations := func(table int) []string {
		routes, _ := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
		var found []string
		for _, entry := range routes {
			found = append(found, prefixOf(entry.Dst, netlink.FAMILY_V4).String())
		}
		return found
	}
	if got := destinations(Table); !slices.Equal(got, []string{"198.51.100.0/24"}) {
		t.Errorf("the tunnel table holds %v", got)
	}
	if got := destinations(ChosenTable); !slices.Equal(got, []string{"0.0.0.0/0"}) {
		t.Errorf("the chosen table holds %v", got)
	}

	chosen, err := netlink.RouteGetWithOptions(net.IP{203, 0, 113, 9}, &netlink.RouteGetOptions{Mark: ChosenMark})
	if err != nil || len(chosen) == 0 || chosen[0].LinkIndex != int(adapter.LUID()) {
		t.Errorf("a chosen program reaches 203.0.113.9 by %v, %v", chosen, err)
	}
}

func TestABypassIsThrownOutOfTheTunnelTable(t *testing.T) {
	dummy(t)
	var bypass Bypass
	physical := Physical{V4: Gateway{LUID: 1, Index: 1}}
	laid, _, err := bypass.Lay(physical, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, nil)
	if err != nil || laid != 1 {
		t.Fatalf("laid %d: %v", laid, err)
	}
	routes, _ := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: Table}, netlink.RT_FILTER_TABLE)
	if len(routes) != 1 || routes[0].Type != unix.RTN_THROW {
		t.Errorf("the table holds %v", routes)
	}
	bypass.Clear()
	routes, _ = netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: Table}, netlink.RT_FILTER_TABLE)
	if len(routes) != 0 {
		t.Errorf("cleared and still %v", routes)
	}
}

func TestASecondBypassMovesOnlyTheDifference(t *testing.T) {
	dummy(t)
	var bypass Bypass
	t.Cleanup(bypass.Clear)
	physical := Physical{V4: Gateway{LUID: 1, Index: 1}}
	kept := netip.MustParsePrefix("198.51.100.0/24")
	if _, _, err := bypass.Lay(physical, []netip.Prefix{kept, netip.MustParsePrefix("203.0.113.0/24")}, nil); err != nil {
		t.Fatalf("the first set: %v", err)
	}

	laid, _, err := bypass.Lay(physical, []netip.Prefix{kept, netip.MustParsePrefix("192.0.2.0/24")}, nil)
	if err != nil || laid != 2 {
		t.Fatalf("laid %d: %v", laid, err)
	}
	routes, _ := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: Table}, netlink.RT_FILTER_TABLE)
	var held []string
	for _, route := range routes {
		held = append(held, route.Dst.String())
	}
	slices.Sort(held)
	if want := []string{"192.0.2.0/24", "198.51.100.0/24"}; !slices.Equal(held, want) {
		t.Errorf("the table holds %v, want %v", held, want)
	}
}

func TestANetworkBehindARouterIsLedToItsGatewayInTheTunnelsTable(t *testing.T) {
	physical := behindARouter()

	routes, stranded := planBypass(physical, []netip.Prefix{
		netip.MustParsePrefix("10.50.0.0/16"),
		netip.MustParsePrefix("5.8.0.0/16"),
	})

	if len(stranded) != 0 {
		t.Fatalf("stranded = %v, want nothing", stranded)
	}
	if len(routes) != 2 {
		t.Fatalf("routes = %v, want the gateway's and the throw route", routes)
	}
	led := routes[0]
	if led.Dst.String() != "10.50.0.0/16" || !led.Gw.Equal(net.ParseIP("192.168.10.1")) ||
		led.LinkIndex != 2 || led.Table != Table || led.Type == unix.RTN_THROW {
		t.Errorf("the network goes by %+v, want via 192.168.10.1 on link 2 in the tunnel's table", led)
	}
	if routes[1].Type != unix.RTN_THROW || routes[1].Dst.String() != "5.8.0.0/16" {
		t.Errorf("the rest goes by %+v, want a throw route", routes[1])
	}
}

func TestASiteInsideANetworkWhoseGatewayIsUnreachableIsThrownToTheMainTable(t *testing.T) {
	routes, _ := planBypass(behindARouter(), []netip.Prefix{netip.MustParsePrefix("10.60.1.0/24")})

	if len(routes) != 1 || routes[0].Type != unix.RTN_THROW || routes[0].Dst.String() != "10.60.1.0/24" {
		t.Errorf("routes = %v, want a throw route", routes)
	}
}

// The DNS guard lets the service's own sockets by on either mark. One with no
// way past the tunnel must not go into it unmarked.
func TestASocketBoundToNoInterfaceCarriesTheTunnelMark(t *testing.T) {
	for _, test := range []struct {
		name  string
		index uint32
		mark  int
	}{
		{"no way past the tunnel", 0, TunnelMark},
		{"an interface past it", 2, Mark},
	} {
		t.Run(test.name, func(t *testing.T) {
			var mark int
			var failure error
			read := func(network, address string, connection syscall.RawConn) error {
				if err := BindControl(test.index)(network, address, connection); err != nil {
					return err
				}
				return connection.Control(func(descriptor uintptr) {
					mark, failure = unix.GetsockoptInt(int(descriptor), unix.SOL_SOCKET, unix.SO_MARK)
				})
			}
			socket, err := (&net.ListenConfig{Control: read}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
			if errors.Is(err, unix.EPERM) {
				t.Skip("marking a socket needs CAP_NET_ADMIN")
			}
			if err != nil || failure != nil {
				t.Fatal(err, failure)
			}
			defer socket.Close()
			if mark != test.mark {
				t.Errorf("mark %#x, want %#x", mark, test.mark)
			}
		})
	}
}

// The file still names the tunnel's servers, yet for a while it would not read:
// the copy stays, and the original comes back once the file reads.
func TestAFileThatWouldNotReadKeepsItsCopyForTheNextTry(t *testing.T) {
	directory := pointResolvConfAt(t)
	original := "nameserver 192.0.2.1\n"
	held := filepath.Join(directory, "etc")
	ResolvConf = filepath.Join(held, "resolv.conf")
	if err := os.Mkdir(held, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ResolvConf, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := replaceResolvConf([]netip.Addr{netip.MustParseAddr("10.8.0.1")}); err != nil {
		t.Fatal(err)
	}
	var again func()
	restoreRetry.Schedule = func(_ time.Duration, retry func()) { again = retry }
	t.Cleanup(func() { restoreRetry.Schedule = nil })
	// A file in the way of the directory: neither read nor gone.
	if err := os.Rename(held, held+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(held, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := RestoreResolvConf(); err == nil {
		t.Fatal("a file whose writer could not be told was answered as restored")
	}
	if _, err := os.Stat(ResolvConfBackup); err != nil || again == nil {
		t.Fatalf("the copy went (%v) or no retry was scheduled", err)
	}

	if err := os.Remove(held); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(held+".away", held); err != nil {
		t.Fatal(err)
	}
	again()

	if content, _ := os.ReadFile(ResolvConf); string(content) != original {
		t.Errorf("came back as %q", content)
	}
	if _, err := os.Stat(ResolvConfBackup); !os.IsNotExist(err) {
		t.Errorf("the saved copy stayed: %v", err)
	}
}

func TestAnAdapterTheMachineDoesNotHaveReadsAsGone(t *testing.T) {
	_, err := (&Adapter{index: 1 << 30, name: "gone0"}).Counters()
	if !errors.Is(err, ErrInterfaceGone) {
		t.Errorf("reading a missing adapter = %v, want it gone", err)
	}
}
