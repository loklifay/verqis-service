package killswitch

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"verqis-service/internal/flowcond"
	"verqis-service/internal/retry"
	"verqis-service/internal/route"
)

func TestOverlappingNetworksBecomeOneInterval(t *testing.T) {
	elements := intervalsOf([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("10.1.0.0/16"),
		netip.MustParsePrefix("192.0.2.7/32"),
	})
	if len(elements) != 4 {
		t.Fatalf("%d elements, want two intervals", len(elements))
	}
	if got := netip.AddrFrom4([4]byte(elements[1].Key)); got != netip.MustParseAddr("11.0.0.0") || !elements[1].IntervalEnd {
		t.Errorf("the first interval ends at %v", got)
	}
}

func TestAnIntervalToTheLastAddressHasNoEnd(t *testing.T) {
	elements := intervalsOf([]netip.Prefix{netip.MustParsePrefix("128.0.0.0/1")})
	if len(elements) != 1 || elements[0].IntervalEnd {
		t.Errorf("planned %v", elements)
	}
}

func TestAContainerPermitBecomesNoRule(t *testing.T) {
	for _, filter := range planBlocking(9, nil, nil) {
		if _, kept := fromBlock(filter); kept && filter.Match == matchContainers {
			t.Errorf("%q became a rule that would let everything past", filter.Name)
		}
	}
}

func TestRulesGoInByWeightAndAPermitBeforeABlock(t *testing.T) {
	ordered := directionOf([]nftRule{
		{weight: 0, permit: false},
		{weight: 12, permit: true},
		{weight: 12, permit: false},
		{weight: 15, permit: true},
		{weight: 13, permit: true, inbound: true},
	}, false)
	if len(ordered) != 4 {
		t.Fatalf("kept %d outbound rules", len(ordered))
	}
	for index, want := range []nftRule{{weight: 15, permit: true}, {weight: 12, permit: true}, {weight: 12}, {weight: 0}} {
		if ordered[index].weight != want.weight || ordered[index].permit != want.permit {
			t.Errorf("rule %d is %+v, want %+v", index, ordered[index], want)
		}
	}
}

func TestTheServiceIsNamedByItsOwnGroup(t *testing.T) {
	directory := t.TempDir()
	group := filepath.Join(directory, "system.slice", "verqis-service.service")
	if err := os.MkdirAll(group, 0o755); err != nil {
		t.Fatal(err)
	}
	membership := filepath.Join(directory, "cgroup")
	if err := os.WriteFile(membership, []byte("0::/system.slice/verqis-service.service\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := readOwnCgroup(membership, directory)
	if err != nil {
		t.Fatal(err)
	}
	var status syscall.Stat_t
	if err := syscall.Stat(group, &status); err != nil {
		t.Fatal(err)
	}
	if identity.level != 2 || identity.id != status.Ino {
		t.Errorf("read %+v", identity)
	}

	if err := os.WriteFile(membership, []byte("0::/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if identity, err := readOwnCgroup(membership, directory); err == nil {
		t.Errorf("the root group named %+v", identity)
	}
}

// stage gives a test a network of its own: a dummy interface holding
// 192.0.2.1/24 inside the container's namespace, where a datagram to .2 leaves
// unless a rule drops it. Without the right to make it, the test is skipped.
func stage(t *testing.T) {
	t.Helper()
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "verqiskill0"}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Skipf("no interface to stage on: %v", err)
	}
	t.Cleanup(func() {
		_ = killSwitchSet.remove()
		_ = netlink.LinkDel(link)
	})
	address, _ := netlink.ParseAddr("192.0.2.1/24")
	if err := netlink.AddrAdd(link, address); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	if _, err := killSwitchSet.standing(); err != nil {
		t.Skipf("no nftables here: %v", err)
	}
}

// send answers whether a datagram to 192.0.2.2 left. A dropped one fails with EPERM at once.
func send(t *testing.T, marked bool) bool {
	t.Helper()
	return sendTo(t, marked, 9)
}

func sendTo(t *testing.T, marked bool, port int) bool {
	t.Helper()
	dialer := net.Dialer{}
	if marked {
		dialer.Control = func(_, _ string, connection syscall.RawConn) error {
			return route.MarkSocket(connection)
		}
	}
	connection, err := dialer.Dial("udp4", net.JoinHostPort("192.0.2.2", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_, err = connection.Write([]byte("x"))
	if errors.Is(err, unix.EPERM) {
		return false
	}
	if err != nil {
		t.Fatalf("sending failed for another reason: %v", err)
	}
	return true
}

func TestTheStrictModeBlocksAllButTheService(t *testing.T) {
	stage(t)
	if !send(t, false) {
		t.Fatal("the network was closed before any rule")
	}

	filters := &LinuxFilters{}
	if err := filters.Block(Plan{Blocking: true, Persistent: true}, nil); err != nil {
		t.Fatalf("not installed: %v", err)
	}
	if send(t, false) {
		t.Error("a datagram left past the strict mode")
	}
	if !send(t, true) {
		t.Error("the service's own marked socket was blocked")
	}
	if standing, err := StandingFilters(); err != nil || standing.Filters == 0 {
		t.Errorf("standing %+v, %v", standing, err)
	}
	if installed := filters.Installed(); !installed.Persistent || installed.Filters == 0 {
		t.Errorf("installed %+v", installed)
	}

	filters.Release()
	if !send(t, true) || !send(t, false) {
		t.Error("the network stayed closed after the release")
	}
	if standing, _ := StandingFilters(); standing.Filters != 0 {
		t.Errorf("%d rules stayed", standing.Filters)
	}
}

func TestAPermittedNetworkIsTheDestination(t *testing.T) {
	stage(t)
	filters := &LinuxFilters{}
	defer filters.Release()

	filters.PermitNetworks([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")})
	if err := filters.Block(Plan{Blocking: true}, nil); err != nil {
		t.Fatal(err)
	}
	if send(t, false) {
		t.Error("another network's permit let the datagram out")
	}

	filters.PermitNetworks([]netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")})
	if err := filters.Block(Plan{Blocking: true}, nil); err != nil {
		t.Fatal(err)
	}
	if !send(t, false) {
		t.Error("the permitted destination was blocked")
	}
}

// A site named past the tunnel has an address only once it is answered.
func TestAnAnsweredDestinationIsLetOutUntilItsRouteComesOff(t *testing.T) {
	stage(t)
	filters := &LinuxFilters{}
	defer filters.Release()
	answered := netip.MustParsePrefix("192.0.2.2/32")

	if err := filters.Block(Plan{Blocking: true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := filters.PermitAnswer(answered); err != nil {
		t.Fatal(err)
	}
	if !send(t, false) {
		t.Error("the answered destination was blocked")
	}
	standing, err := StandingFilters()
	if err != nil {
		t.Fatal(err)
	}
	if installed := filters.Installed(); standing.Composition != installed.Composition || standing.Filters != installed.Filters {
		t.Errorf("reads %d rules composed otherwise than the %d put in", standing.Filters, installed.Filters)
	}

	if err := filters.Block(Plan{Blocking: true, TunnelLUID: 1}, nil); err != nil {
		t.Fatal(err)
	}
	if !send(t, false) {
		t.Error("a new set dropped the answered destination")
	}

	filters.ForgetAnswers([]netip.Prefix{answered})
	if send(t, false) {
		t.Error("a forgotten destination was let out")
	}
}

func TestAForgottenDestinationIsClosedOnceTheRulesGoIn(t *testing.T) {
	stage(t)
	retries := &attempts{}
	filters := &LinuxFilters{closing: answerClosing{retry: setRetry{retry.Paced{Schedule: retries.schedule}}}}
	defer filters.Release()
	answered := netip.MustParsePrefix("192.0.2.2/32")
	if err := filters.PermitAnswer(answered); err != nil {
		t.Fatal(err)
	}
	if err := filters.Block(Plan{Blocking: true}, nil); err != nil {
		t.Fatal(err)
	}

	// The kernel refuses a chain name this long.
	name := killSwitchSet.name
	killSwitchSet.name = strings.Repeat("x", 300)
	filters.ForgetAnswers([]netip.Prefix{answered})
	killSwitchSet.name = name
	if !send(t, false) {
		t.Fatal("the refused batch closed the destination")
	}

	retries.run(t)
	if send(t, false) {
		t.Error("the retry left the forgotten destination open")
	}
}

// The strict set outlives the service, what answers opened does not.
func TestTheStrictSetLeftBehindHoldsNoAnsweredDestination(t *testing.T) {
	stage(t)
	filters := &LinuxFilters{}
	defer filters.Release()

	if err := filters.PermitAnswer(netip.MustParsePrefix("192.0.2.2/32")); err != nil {
		t.Fatal(err)
	}
	if err := filters.Block(Plan{Blocking: true, Persistent: true}, nil); err != nil {
		t.Fatal(err)
	}
	if !send(t, false) {
		t.Fatal("the answered destination was blocked")
	}

	filters.Outlive()
	if send(t, false) {
		t.Error("the set left behind let the answered destination out")
	}
}

func TestARefusedSetIsLaidAgainBeforeTheServiceGoes(t *testing.T) {
	stage(t)
	name := killSwitchSet.name
	filters := &LinuxFilters{pause: func(time.Duration) { killSwitchSet.name = name }}
	defer filters.Release()
	if err := filters.PermitAnswer(netip.MustParsePrefix("192.0.2.2/32")); err != nil {
		t.Fatal(err)
	}
	if err := filters.Block(Plan{Blocking: true, Persistent: true}, nil); err != nil {
		t.Fatal(err)
	}

	// The kernel refuses a chain name this long.
	killSwitchSet.name = strings.Repeat("x", 300)
	filters.Outlive()
	killSwitchSet.name = name

	if send(t, false) {
		t.Error("the refused batch left the answered destination open behind the service")
	}
}

// The session comes down after the set was readied to stand alone.
func TestTheSetLaidAsTheSessionEndsStandsWithoutTheServiceToo(t *testing.T) {
	stage(t)
	link, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	filters := &LinuxFilters{Tracker: &fakeTracker{}}
	defer filters.Release()
	chosen := []string{"/usr/bin/bank"}
	tunnel := uint64(link.Attrs().Index)
	if err := filters.Block(Plan{Blocking: true, Persistent: true, TunnelLUID: tunnel, Chosen: chosen}, nil); err != nil {
		t.Fatal(err)
	}

	filters.Outlive()
	if err := filters.Block(Plan{Blocking: true, Persistent: true, Chosen: chosen}, nil); err != nil {
		t.Fatal(err)
	}

	if send(t, false) {
		t.Error("the set was narrowed to programs nobody marks any more")
	}
	if err := filters.PermitAnswer(netip.MustParsePrefix("192.0.2.2/32")); err == nil || send(t, false) {
		t.Error("a name answered after the service began to stop opened its destination")
	}
}

func TestTheTunnelInterfaceIsLetThrough(t *testing.T) {
	stage(t)
	link, err := netlink.LinkByName("verqiskill0")
	if err != nil {
		t.Fatal(err)
	}
	filters := &LinuxFilters{}
	if err := filters.Block(Plan{Blocking: true, TunnelLUID: uint64(link.Attrs().Index)}, nil); err != nil {
		t.Fatal(err)
	}
	defer filters.Release()
	if !send(t, false) {
		t.Error("the tunnel's own interface was blocked")
	}
}

func TestARefusalRefusesWhatItNamesAlone(t *testing.T) {
	stage(t)
	var refusals RefusalGuard
	if err := refusals.Start(Refusals{}, always); err != nil {
		t.Fatal(err)
	}
	defer refusals.Release()
	if !send(t, false) {
		t.Fatal("an empty refusal set refused")
	}
	if err := refusals.Refuse(netip.MustParsePrefix("192.0.2.2/32"), flowcond.Condition{}); err != nil {
		t.Fatal(err)
	}
	if send(t, false) {
		t.Error("the refused address was reached")
	}
}

func TestANewSetOfRefusalsKeepsWhatAnswersRefused(t *testing.T) {
	stage(t)
	var refusals RefusalGuard
	if err := refusals.Start(Refusals{Networks: prefixes(t, "198.51.100.0/24")}, always); err != nil {
		t.Fatal(err)
	}
	defer refusals.Release()
	if err := refusals.Refuse(netip.MustParsePrefix("192.0.2.2/32"), flowcond.Condition{}); err != nil {
		t.Fatal(err)
	}

	if err := refusals.Replace(Refusals{Networks: prefixes(t, "203.0.113.0/24")}, always); err != nil {
		t.Fatal(err)
	}
	if send(t, false) {
		t.Error("what an answer refused was reached once the named networks changed")
	}
	if err := refusals.Start(Refusals{}, always); err != nil {
		t.Fatal(err)
	}
	if !send(t, false) {
		t.Error("a new session's set refused what the last one's answers did")
	}
}

func TestAHeldRefusalRefusesItsFlowsAlone(t *testing.T) {
	stage(t)
	var refusals RefusalGuard
	held := []flowcond.Refusal{{
		Prefix: netip.MustParsePrefix("192.0.2.0/24"),
		When:   flowcond.Condition{Protocol: flowcond.UDP, Ports: "443,6881-6889"},
	}}
	if err := refusals.Start(Refusals{Held: held}, always); err != nil {
		t.Fatal(err)
	}
	defer refusals.Release()

	for _, port := range []int{443, 6881, 6885, 6889} {
		if sendTo(t, false, port) {
			t.Errorf("a datagram to the held port %d left", port)
		}
	}
	for _, port := range []int{9, 444, 6890} {
		if !sendTo(t, false, port) {
			t.Errorf("a datagram to port %d, which no condition holds, was refused", port)
		}
	}
}

func TestAHeldRefusalBecomesARuleOnItsProtocolAndPorts(t *testing.T) {
	plan := planHeldRefusals([]flowcond.Refusal{{
		Prefix: netip.MustParsePrefix("192.0.2.0/24"),
		When:   flowcond.Condition{Ports: "443,6881-6889"},
	}})

	rules := rulesOf(plan)
	if len(rules) != 1 {
		t.Fatalf("%d rules, want one", len(rules))
	}
	match := rules[0].match
	if rules[0].inbound || rules[0].permit ||
		!slices.Equal(match.protocols, []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP}) ||
		!slices.Equal(match.destinationRanges, []flowcond.Range{{From: 443, To: 443}, {From: 6881, To: 6889}}) ||
		!slices.Equal(match.remote, prefixes(t, "192.0.2.0/24")) {
		t.Errorf("the held refusal reads as %+v", rules[0])
	}
	if got := len(destinationsOf(match)); got != 2 {
		t.Errorf("%d destination matches, want one for the port and one for the range", got)
	}
}

func always() bool { return true }

// In the input chain the destination is this machine, which is where the port
// the client opened lives.
func TestAnExceptedPortIsTheLocalOne(t *testing.T) {
	rules := rulesOf(planInvisible(1, prefixes(t, "192.168.0.0/16"), []uint16{8080}))

	found := false
	for _, rule := range rules {
		if !rule.inbound {
			t.Errorf("a rule of the invisibility set sits on the output hook: %+v", rule)
		}
		if len(rule.match.destinationPorts) == 1 && rule.match.destinationPorts[0] == 8080 {
			found = true
			if !rule.permit || len(rule.match.sourcePorts) != 0 ||
				len(rule.match.protocols) != 1 || rule.match.protocols[0] != unix.IPPROTO_TCP {
				t.Errorf("the port reads as %+v", rule)
			}
		}
	}
	if !found {
		t.Error("the excepted port did not reach the rules")
	}
}

func TestTheDHCPServerOnThisMachineAnswersFromItsOwnPort(t *testing.T) {
	var found int
	for _, filter := range planBlocking(1, nil, nil) {
		if filter.Match != matchDHCPServer {
			continue
		}
		rule, kept := fromBlock(filter)
		if !kept {
			t.Fatalf("%q became no rule", filter.Name)
		}
		found++
		from, to := uint16(dhcpServerPort), uint16(dhcpClientPort)
		if rule.inbound {
			from, to = to, from
		}
		if !slices.Equal(rule.match.sourcePorts, []uint16{from}) ||
			!slices.Equal(rule.match.destinationPorts, []uint16{to}) ||
			!slices.Equal(rule.match.protocols, []byte{unix.IPPROTO_UDP}) {
			t.Errorf("%q reads as %+v", filter.Name, rule.match)
		}
	}
	if found != 2 {
		t.Errorf("%d DHCP server rules, want both ways", found)
	}
}

func TestTheDNSGuardKeepsNamesOnTheTunnelResolvers(t *testing.T) {
	stage(t)
	var guard DNSGuard
	defer guard.Release()

	if err := guard.Protect([]netip.Addr{netip.MustParseAddr("10.8.1.1")}, nil, nil, false, always); err != nil {
		t.Fatalf("not installed: %v", err)
	}
	if sendTo(t, false, dnsPort) {
		t.Error("a query left for a resolver the tunnel did not name")
	}
	if !sendTo(t, false, 9) {
		t.Error("the guard blocked more than names")
	}
	if !sendTo(t, true, dnsPort) {
		t.Error("the service's own query was blocked")
	}

	if err := guard.Protect([]netip.Addr{netip.MustParseAddr("192.0.2.2")}, nil, nil, false, always); err != nil {
		t.Fatal(err)
	}
	if !sendTo(t, false, dnsPort) {
		t.Error("the tunnel's own resolver was blocked")
	}
}

func TestADNSGuardAnEarlierRunLeftIsSweptAndTheKillSwitchStays(t *testing.T) {
	stage(t)
	var leftover DNSGuard
	if err := leftover.Protect([]netip.Addr{netip.MustParseAddr("10.8.1.1")}, nil, nil, false, always); err != nil {
		t.Fatalf("not installed: %v", err)
	}
	if sendTo(t, false, dnsPort) {
		t.Fatal("the leftover guard let a query out")
	}
	if err := killSwitchSet.install(rulesOf(planBlocking(0, nil, nil))); err != nil {
		t.Fatal(err)
	}
	before := killSwitchSet.mustStand(t)

	SweepSessionSets()

	if guard := (nftSet{name: dnsGuardSet}); guard.mustStand(t) != 0 {
		t.Error("the DNS guard an earlier run left still stands")
	}
	if after := killSwitchSet.mustStand(t); before == 0 || after != before {
		t.Errorf("the kill switch set went from %d to %d rules", before, after)
	}
}

func (s *nftSet) mustStand(t *testing.T) int {
	t.Helper()
	standing, err := s.standing()
	if err != nil {
		t.Fatal(err)
	}
	return standing
}

// sendMarked answers whether a datagram carrying [mark] left, as a program the
// split by application marked sends it.
func sendMarked(t *testing.T, mark int) bool {
	t.Helper()
	dialer := net.Dialer{Control: func(_, _ string, connection syscall.RawConn) error {
		var failure error
		if err := connection.Control(func(descriptor uintptr) {
			failure = unix.SetsockoptInt(int(descriptor), unix.SOL_SOCKET, unix.SO_MARK, mark)
		}); err != nil {
			return err
		}
		return failure
	}}
	connection, err := dialer.Dial("udp4", "192.0.2.2:9")
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_, err = connection.Write([]byte("x"))
	if errors.Is(err, unix.EPERM) {
		return false
	}
	if err != nil {
		t.Fatalf("sending failed for another reason: %v", err)
	}
	return true
}

func TestAnExcludedProgramPassesBesideTheSplit(t *testing.T) {
	stage(t)
	filters := &LinuxFilters{}
	defer filters.Release()

	if err := filters.Block(Plan{Blocking: true, BesideDriver: true}, nil); err != nil {
		t.Fatal(err)
	}

	if !sendMarked(t, route.ExcludedMark) {
		t.Error("an excluded program was blocked")
	}
	if send(t, false) {
		t.Error("an unmarked datagram left past the kill switch")
	}
}

func TestAChosenProgramAloneIsBlockedOutsideTheTunnel(t *testing.T) {
	stage(t)
	filters := &LinuxFilters{}
	defer filters.Release()

	// The loopback stands in for a tunnel elsewhere than the staged link.
	if err := filters.Block(Plan{Blocking: true, TunnelLUID: 1, Chosen: []string{"/usr/bin/bank"}}, nil); err != nil {
		t.Fatal(err)
	}

	if sendMarked(t, route.ChosenMark) {
		t.Error("a chosen program left outside the tunnel")
	}
	if !send(t, false) {
		t.Error("a program nobody chose was blocked")
	}
}

func TestTheStrictModeWithoutATunnelHoldsTheWholeMachine(t *testing.T) {
	stage(t)
	filters := &LinuxFilters{}
	defer filters.Release()

	if err := filters.Block(Plan{Blocking: true, Persistent: true, Chosen: []string{"/usr/bin/bank"}}, nil); err != nil {
		t.Fatal(err)
	}

	if send(t, false) {
		t.Error("without a session the strict mode let an unmarked datagram out")
	}
}

func TestTheGateLetsTheChosenProgramsOntoTheTunnel(t *testing.T) {
	stage(t)
	link, err := netlink.LinkByName("verqiskill0")
	if err != nil {
		t.Fatal(err)
	}
	var gate TunnelGate
	if err := gate.Start(uint64(link.Attrs().Index), nil); err != nil {
		t.Fatal(err)
	}
	defer gate.Release()

	if send(t, false) {
		t.Error("a program nobody chose went onto the tunnel")
	}
	if !sendMarked(t, route.ChosenMark) {
		t.Error("a chosen program was kept off the tunnel")
	}
}

func TestANewGateKeepsWhatAnswersOpened(t *testing.T) {
	stage(t)
	link, err := netlink.LinkByName("verqiskill0")
	if err != nil {
		t.Fatal(err)
	}
	tunnel := uint64(link.Attrs().Index)
	var gate TunnelGate
	if err := gate.Start(tunnel, nil); err != nil {
		t.Fatal(err)
	}
	defer gate.Release()
	if err := gate.Permit(netip.MustParsePrefix("192.0.2.2/32")); err != nil {
		t.Fatal(err)
	}

	if err := gate.Start(tunnel, nil); err != nil {
		t.Fatal(err)
	}
	if !send(t, false) {
		t.Error("what an answer opened was closed once the gate was laid again")
	}
	gate.Release()
	if err := gate.Start(tunnel, nil); err != nil {
		t.Fatal(err)
	}
	if send(t, false) {
		t.Error("a new session's gate opened what the last one's answers did")
	}
}

func TestAnOpenGateClosesWhatNoRouteCarries(t *testing.T) {
	stage(t)
	link, err := netlink.LinkByName("verqiskill0")
	if err != nil {
		t.Fatal(err)
	}
	var gate TunnelGate
	if err := gate.Start(uint64(link.Attrs().Index), prefixes(t, "203.0.113.0/24")); err != nil {
		t.Fatal(err)
	}
	defer gate.Release()
	answered := netip.MustParsePrefix("192.0.2.2/32")
	if err := gate.Permit(answered); err != nil {
		t.Fatal(err)
	}

	if err := gate.Retain([]netip.Prefix{answered}); err != nil {
		t.Fatal(err)
	}
	if !send(t, false) {
		t.Error("an answer its route still carries was closed")
	}
	if err := gate.Retain(nil); err != nil {
		t.Fatal(err)
	}
	if send(t, false) {
		t.Error("an answer no route carries stayed open")
	}
	if err := gate.Permit(answered); err != nil {
		t.Fatal(err)
	}
	if !send(t, false) {
		t.Error("an answer that came again did not open")
	}
}

type fakeTracker struct {
	tracked [][]string
	failure error
}

func (f *fakeTracker) Track(paths []string) error {
	f.tracked = append(f.tracked, paths)
	return f.failure
}

func TestWithoutATunnelATrackedListIsHeldAlone(t *testing.T) {
	stage(t)
	tracker := &fakeTracker{}
	filters := &LinuxFilters{Tracker: tracker}
	defer filters.Release()

	if err := filters.Block(Plan{Blocking: true, Persistent: true, Chosen: []string{"/usr/bin/bank"}}, nil); err != nil {
		t.Fatal(err)
	}

	if len(tracker.tracked) != 1 || len(tracker.tracked[0]) != 1 {
		t.Errorf("tracked %q", tracker.tracked)
	}
	if sendMarked(t, route.ChosenMark) {
		t.Error("a chosen program left without a tunnel")
	}
	if !send(t, false) {
		t.Error("a program nobody chose was blocked")
	}

	filters.Outlive()
	if send(t, false) {
		t.Error("the set the service leaves behind lets an unmarked datagram out")
	}
}

func TestAListTheTrackerRefusesHoldsTheWholeMachine(t *testing.T) {
	stage(t)
	filters := &LinuxFilters{Tracker: &fakeTracker{failure: errors.New("no cgroup v2")}}
	defer filters.Release()

	if err := filters.Block(Plan{Blocking: true, Persistent: true, Chosen: []string{"/usr/bin/bank"}}, nil); err != nil {
		t.Fatal(err)
	}

	if send(t, false) {
		t.Error("an unmarked datagram left while the chosen programs could not be told apart")
	}
}

func TestReleaseEndsTheTracking(t *testing.T) {
	stage(t)
	tracker := &fakeTracker{}
	filters := &LinuxFilters{Tracker: tracker}
	if err := filters.Block(Plan{Blocking: true, Chosen: []string{"/usr/bin/bank"}}, nil); err != nil {
		t.Fatal(err)
	}

	filters.Release()

	if last := tracker.tracked[len(tracker.tracked)-1]; last != nil {
		t.Errorf("still tracking %q", last)
	}
}

type fakeMarker struct{ marked []string }

func (m *fakeMarker) Block(paths []string) (int, error) {
	m.marked = paths
	return len(paths), nil
}

func TestABlockedProgramReachesTheLocalNetworkOnlyPastTheTunnel(t *testing.T) {
	stage(t)
	link, err := netlink.LinkByName("verqiskill0")
	if err != nil {
		t.Fatal(err)
	}
	marker := &fakeMarker{}
	block := NewAppBlock(marker)
	defer block.Release()

	// The loopback stands in for a tunnel elsewhere than the staged link.
	block.Hold(1, []string{"/usr/bin/game"}, nil)
	if block.State() != AppBlockActive || len(marker.marked) != 1 {
		t.Fatalf("%q, %d programs marked", block.State(), len(marker.marked))
	}
	if sendMarked(t, route.BlockedMark) {
		t.Error("a blocked program reached the network")
	}
	if !send(t, false) {
		t.Error("a program nobody blocked was blocked")
	}

	block.Hold(1, []string{"/usr/bin/game"}, prefixes(t, "192.0.2.0/24"))
	if !sendMarked(t, route.BlockedMark) {
		t.Error("with the bypass a blocked program did not reach the local network")
	}

	block.Hold(uint64(link.Attrs().Index), []string{"/usr/bin/game"}, prefixes(t, "192.0.2.0/24"))
	if sendMarked(t, route.BlockedMark) {
		t.Error("a local network the tunnel carries let a blocked program out")
	}

	report, held := block.Report()
	if !held || !report.Counted || report.RefusedPackets < 1 || report.Programs != 1 {
		t.Errorf("after a refused datagram the report reads %+v, %v", report, held)
	}

	block.Release()
	if !sendMarked(t, route.BlockedMark) || marker.marked != nil {
		t.Error("the block outlived the session")
	}
}

func TestOnlyACountedSetCountsAndOnlyItsDrops(t *testing.T) {
	for _, test := range []struct {
		permit, counted, counts bool
	}{{false, true, true}, {true, true, false}, {false, false, false}} {
		counts := false
		for _, expression := range verdictOf(test.permit, test.counted) {
			if _, ok := expression.(*expr.Counter); ok {
				counts = true
			}
		}
		if counts != test.counts {
			t.Errorf("permit %v, counted %v: counts %v", test.permit, test.counted, counts)
		}
	}
}

func TestANewListKeepsTheRulesAndTheirCount(t *testing.T) {
	stage(t)
	block := NewAppBlock(&fakeMarker{})
	defer block.Release()

	block.Hold(1, []string{"/usr/bin/game"}, nil)
	if sendMarked(t, route.BlockedMark) {
		t.Fatal("a blocked program reached the network")
	}
	block.Hold(1, []string{"/usr/bin/game", "/usr/bin/other"}, nil)

	if report, _ := block.Report(); report.RefusedPackets < 1 || report.Programs != 2 {
		t.Errorf("after a longer list the report reads %+v", report)
	}
}

// swapLastVerdict replaces the set's last outbound rule with one that decides
// the other way, leaving the count as it was.
func swapLastVerdict(t *testing.T, s *nftSet) {
	t.Helper()
	connection, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	chain := s.chain(false)
	rules, err := connection.GetRules(table(), chain)
	if err != nil || len(rules) == 0 {
		t.Fatalf("%d rules to swap: %v", len(rules), err)
	}
	last := rules[len(rules)-1]
	exprs := slices.Clone(last.Exprs)
	verdict, ok := exprs[len(exprs)-1].(*expr.Verdict)
	if !ok {
		t.Fatalf("the last rule ends in %T", exprs[len(exprs)-1])
	}
	flipped := expr.VerdictAccept
	if verdict.Kind == expr.VerdictAccept {
		flipped = expr.VerdictDrop
	}
	exprs[len(exprs)-1] = &expr.Verdict{Kind: flipped}
	if err := connection.DelRule(last); err != nil {
		t.Fatal(err)
	}
	connection.AddRule(&nftables.Rule{Table: table(), Chain: chain, Exprs: exprs})
	if err := connection.Flush(); err != nil {
		t.Fatal(err)
	}
}

func TestTheStandingSetIsCountedAsItWasInstalled(t *testing.T) {
	stage(t)
	filters := &LinuxFilters{}
	defer filters.Release()
	if err := filters.Block(Plan{Blocking: true, Persistent: true}, nil); err != nil {
		t.Fatal(err)
	}

	standing, err := filters.Standing()
	if err != nil {
		t.Fatal(err)
	}
	if installed := filters.Installed(); standing.Filters != installed.Filters {
		t.Errorf("%d rules standing of the %d installed", standing.Filters, installed.Filters)
	}
}

func TestARuleSwappedForAnotherChangesTheComposition(t *testing.T) {
	stage(t)
	filters := &LinuxFilters{}
	defer filters.Release()
	if err := filters.Block(Plan{Blocking: true, Persistent: true}, nil); err != nil {
		t.Fatal(err)
	}
	installed := filters.Installed()
	standing, err := filters.Standing()
	if err != nil {
		t.Fatal(err)
	}
	if installed.Composition == "" || standing.Composition != installed.Composition {
		t.Fatalf("installed %q, standing %q", installed.Composition, standing.Composition)
	}

	swapLastVerdict(t, killSwitchSet)

	swapped, err := filters.Standing()
	if err != nil {
		t.Fatal(err)
	}
	if swapped.Filters != standing.Filters || swapped.Composition == installed.Composition {
		t.Errorf("%d rules composed %q after a swap, %d composed %q before",
			swapped.Filters, swapped.Composition, standing.Filters, installed.Composition)
	}
}

func TestCountersLeaveTheCompositionAlone(t *testing.T) {
	stage(t)
	counted := &nftSet{name: "composed", counted: true}
	t.Cleanup(func() { _ = counted.remove() })
	if err := counted.install(rulesOf(planFilters(Plan{Blocking: true}, nil, nil))); err != nil {
		t.Fatal(err)
	}
	before, err := counted.read()
	if err != nil {
		t.Fatal(err)
	}

	if send(t, false) {
		t.Fatal("the datagram meant for the counters left")
	}

	after, err := counted.read()
	if err != nil {
		t.Fatal(err)
	}
	if dropped, err := counted.dropped(); err != nil || dropped == 0 {
		t.Fatalf("%d drops counted: %v", dropped, err)
	}
	if after.composition != before.composition {
		t.Error("a counter moving changed the composition")
	}
}
