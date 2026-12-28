package killswitch

import (
	"net/netip"
	"strings"
	"testing"
)

func prefixes(t *testing.T, values ...string) []netip.Prefix {
	t.Helper()
	parsed := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			t.Fatalf("bad prefix %q: %v", value, err)
		}
		parsed = append(parsed, prefix)
	}
	return parsed
}

// A count of filters says nothing of whom they block, the blocks among them do.
func TestTheReachIsReadFromTheBlocks(t *testing.T) {
	cases := []struct {
		name                                string
		filters, unconditional, conditional int
		wanted                              Reach
	}{
		{"nothing standing", 0, 0, 0, ""},
		{"the whole machine", 30, 4, 0, ReachMachine},
		{"the chosen programs", 14, 0, 4, ReachChosen},
		{"a block gone", 29, 3, 0, ReachPartial},
		{"permits alone", 26, 0, 0, ReachPartial},
		{"both kinds", 34, 4, 4, ReachPartial},
	}
	for _, wanted := range cases {
		if reach := reachOf(wanted.filters, wanted.unconditional, wanted.conditional); reach != wanted.wanted {
			t.Errorf("%s: reach %q, want %q", wanted.name, reach, wanted.wanted)
		}
	}
}

func TestEveryPermitOutweighsTheBlock(t *testing.T) {
	plan := planBlocking(7, prefixes(t, "192.168.0.0/16", "fd00::/8"),
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")})

	for _, filter := range plan {
		if filter.Permit && filter.Weight <= weightBlockEverything {
			t.Errorf("%q permits at weight %d, the block sits at %d",
				filter.Name, filter.Weight, weightBlockEverything)
		}
		if !filter.Permit && filter.Weight != weightBlockEverything {
			t.Errorf("%q blocks at weight %d rather than %d",
				filter.Name, filter.Weight, weightBlockEverything)
		}
	}
}

func TestTheBlockCoversBothFamiliesBothWays(t *testing.T) {
	plan := planBlocking(0, nil, nil)

	seen := map[string]bool{}
	for _, filter := range plan {
		if filter.Match == matchEverything {
			seen[filter.Family.String()+wayOf(filter.Inbound)] = true
		}
	}
	if len(seen) != 4 {
		t.Fatalf("the block covers %d of the four layers: %v", len(seen), seen)
	}
}

func TestNoTunnelMeansNoTunnelPermit(t *testing.T) {
	if got := count(planBlocking(0, nil, nil), matchTunnel); got != 0 {
		t.Errorf("%d permits for an adapter that does not exist", got)
	}
	if got := count(planBlocking(9, nil, nil), matchTunnel); got != 4 {
		t.Errorf("the adapter is permitted %d times, want all four layers", got)
	}
}

// A container's traffic is forwarded by the host's routes, so it passes only
// while a tunnel is there to take it, and only out.
func TestContainersPassOnlyBesideATunnel(t *testing.T) {
	for name, plan := range map[string][]blockFilter{
		"the machine":         planBlocking(0, nil, nil),
		"the chosen programs": planChosen([]string{`C:\app.exe`}, 0, nil, nil),
	} {
		if got := count(plan, matchContainers); got != 0 {
			t.Errorf("%s: %d container permits without a tunnel", name, got)
		}
	}
	for name, plan := range map[string][]blockFilter{
		"the machine":         planBlocking(9, nil, nil),
		"the chosen programs": planChosen([]string{`C:\app.exe`}, 9, nil, nil),
	} {
		if got := count(plan, matchContainers); got != 2 {
			t.Errorf("%s: containers are permitted %d times, want both families outbound", name, got)
		}
		for _, filter := range plan {
			if filter.Match == matchContainers && filter.Inbound {
				t.Errorf("%s: %q opens a published port", name, filter.Name)
			}
		}
	}
}

func TestTheAdapterJoiningTheSessionIsPermittedBesideIt(t *testing.T) {
	for _, plan := range []Plan{
		{Blocking: true, TunnelLUID: 9, JoiningLUID: 11},
		{Blocking: true, TunnelLUID: 9, JoiningLUID: 11, Chosen: []string{`C:\app.exe`}},
	} {
		permitted := map[uint64]int{}
		for _, filter := range planFilters(plan, nil, nil) {
			if filter.Match == matchTunnel && filter.Permit {
				permitted[filter.Tunnel]++
			}
		}
		if permitted[9] != 4 || permitted[11] != 4 {
			t.Errorf("chosen %v: permits by adapter %v, want all four layers of both", plan.Chosen, permitted)
		}
	}
	if got := count(planFilters(Plan{Blocking: true, JoiningLUID: 11}, nil, nil), matchTunnel); got != 0 {
		t.Errorf("%d permits for an adapter joining no session", got)
	}
}

func TestAPrefixOnlyReachesItsOwnFamily(t *testing.T) {
	plan := planBlocking(1, prefixes(t, "10.0.0.0/8", "192.168.0.0/16", "fe80::/10"), nil)

	for _, filter := range plan {
		if filter.Match != matchNetwork {
			continue
		}
		for _, network := range filter.Networks {
			if familyOf(network.Addr()) != filter.Family {
				t.Errorf("%q carries %v on the %s layer", filter.Name, network, filter.Family)
			}
		}
	}
	if got := count(plan, matchNetwork); got != 4 {
		t.Errorf("%d prefix permits, want one per family both ways", got)
	}
}

func TestThePrefixesOfAFamilyShareOneFilter(t *testing.T) {
	plan := planBlocking(1, prefixes(t, "10.0.0.0/8", "192.168.0.0/16", "fe80::/10"), nil)

	seen := 0
	for _, filter := range plan {
		if filter.Match != matchNetwork {
			continue
		}
		seen++
		want := 1
		if filter.Family == familyV4 {
			want = 2
		}
		if len(filter.Networks) != want {
			t.Errorf("%q carries %d prefixes, want %d",
				filter.Name, len(filter.Networks), want)
		}
	}
	if seen == 0 {
		t.Fatal("nothing permitted a network at all")
	}
}

// An empty permit would have no conditions, which WFP reads as everything on
// the layer.
func TestAFamilyWithNoPrefixGetsNoPermit(t *testing.T) {
	plan := planBlocking(1, prefixes(t, "10.0.0.0/8"), nil)

	for _, filter := range plan {
		if filter.Match == matchNetwork && filter.Family == familyV6 {
			t.Fatalf("%q permits an empty set", filter.Name)
		}
	}
	if got := count(plan, matchNetwork); got != 2 {
		t.Errorf("%d prefix permits, want the one family both ways", got)
	}
}

func TestAResolverIsPermittedOutboundOnly(t *testing.T) {
	plan := planBlocking(1, nil, []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("2606:4700:4700::1111"),
	})

	for _, filter := range plan {
		if filter.Match == matchResolver && filter.Inbound {
			t.Errorf("%q permits a resolver inbound", filter.Name)
		}
	}
	if got := count(plan, matchResolver); got != 2 {
		t.Errorf("%d resolver permits, want one for each address", got)
	}
}

func TestDHCPIsPermittedOnIPv4BothWays(t *testing.T) {
	plan := planBlocking(1, nil, nil)

	for _, filter := range plan {
		if filter.Match == matchDHCP && filter.Family != familyV4 {
			t.Errorf("%q permits DHCP on %s", filter.Name, filter.Family)
		}
	}
	if got := count(plan, matchDHCP); got != 2 {
		t.Errorf("%d DHCP permits, want both ways", got)
	}
}

// Hyper-V's Default Switch leases its addresses from the host (upstream #3514).
func TestADHCPServerOnThisMachineIsPermittedOnIPv4BothWays(t *testing.T) {
	plan := planBlocking(1, nil, nil)

	for _, filter := range plan {
		if filter.Match == matchDHCPServer && filter.Family != familyV4 {
			t.Errorf("%q permits a DHCP server on %s", filter.Name, filter.Family)
		}
	}
	if got := count(plan, matchDHCPServer); got != 2 {
		t.Errorf("%d DHCP server permits, want both ways", got)
	}
}

func TestTheServicePermitsItselfEverywhere(t *testing.T) {
	plan := planBlocking(0, nil, nil)

	if got := count(plan, matchOwnService); got != 4 {
		t.Errorf("%d permits for this service, want all four layers", got)
	}
	for _, filter := range plan {
		if filter.Match != matchOwnService {
			continue
		}
		if !strings.Contains(filter.Name, "service") {
			t.Errorf("%q does not say what it permits", filter.Name)
		}
	}
}

func TestNeighbourDiscoveryIsPermitted(t *testing.T) {
	plan := planBlocking(0, nil, nil)

	byType := map[uint16][]blockFilter{}
	for _, filter := range plan {
		if filter.Match != matchNDP {
			continue
		}
		if filter.Family != familyV6 {
			t.Errorf("%q permits neighbour discovery on IPv4", filter.Name)
		}
		byType[filter.ICMPType] = append(byType[filter.ICMPType], filter)
	}

	wanted := map[uint16]int{
		icmpRouterSolicitation:    1,
		icmpRouterAdvertisement:   1,
		icmpNeighborSolicitation:  2,
		icmpNeighborAdvertisement: 2,
		icmpRedirect:              1,
	}
	for kind, times := range wanted {
		if got := len(byType[kind]); got != times {
			t.Errorf("ICMPv6 %d is permitted %d times, wanted %d",
				kind, got, times)
		}
	}
	if len(byType) != len(wanted) {
		t.Errorf("%d kinds of message permitted, wanted %d",
			len(byType), len(wanted))
	}
}

func TestBothFamiliesRenewTheirLease(t *testing.T) {
	plan := planBlocking(0, nil, nil)

	if got := count(plan, matchDHCP); got != 2 {
		t.Errorf("%d DHCP permits, wanted one each way", got)
	}
	if got := count(plan, matchDHCPv6); got != 2 {
		t.Errorf("%d DHCPv6 permits, wanted one each way", got)
	}
	for _, filter := range plan {
		if filter.Match == matchDHCPv6 && filter.Family != familyV6 {
			t.Errorf("%q permits DHCPv6 on IPv4", filter.Name)
		}
	}
}

func TestAnIncludingListHoldsOnlyTheChosenPrograms(t *testing.T) {
	chosen := []string{`C:\Program Files\App\app.exe`, `C:\Games\game.exe`}
	plan := planFilters(Plan{TunnelLUID: 3, Chosen: chosen}, nil, nil)

	if got := count(plan, matchEverything); got != 0 {
		t.Errorf("%d machine-wide blocks under an including list", got)
	}
	if got := count(plan, matchChosen); got != 4 {
		t.Errorf("the chosen programs are blocked on %d layers, want all four", got)
	}
	for _, filter := range plan {
		if filter.Match == matchChosen && len(filter.Applications) != len(chosen) {
			t.Errorf("%q names %d programs, want %d", filter.Name, len(filter.Applications), len(chosen))
		}
	}
	if got := count(plan, matchTunnel); got != 4 {
		t.Errorf("the tunnel is permitted %d times, want all four layers", got)
	}
}

func TestTheChosenProgramsNeedNoSystemPermits(t *testing.T) {
	plan := planFilters(Plan{Chosen: []string{`C:\App\app.exe`}}, nil, nil)

	for _, match := range []blockMatch{matchOwnService, matchDHCP, matchDHCPv6, matchNDP} {
		if got := count(plan, match); got != 0 {
			t.Errorf("%d permits of kind %d, which a held program does not need", got, match)
		}
	}
}

func TestChosenPermitsOutweighTheirBlock(t *testing.T) {
	plan := planFilters(Plan{
		TunnelLUID: 7,
		Chosen:     []string{`C:\App\app.exe`},
	}, prefixes(t, "192.168.0.0/16"), []netip.Addr{netip.MustParseAddr("1.1.1.1")})

	for _, filter := range plan {
		if filter.Permit && filter.Weight <= weightBlockEverything {
			t.Errorf("%q permits at weight %d, the block sits at %d",
				filter.Name, filter.Weight, weightBlockEverything)
		}
	}
	if got := count(plan, matchNetwork); got != 2 {
		t.Errorf("the local network is permitted %d times, want both ways", got)
	}
	if got := count(plan, matchResolver); got != 1 {
		t.Errorf("the resolver exception is permitted %d times, want once outbound", got)
	}
}
