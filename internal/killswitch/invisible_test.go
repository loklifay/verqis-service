package killswitch

import "testing"

func TestInvisibilityActsOnlyOnWhatComesIn(t *testing.T) {
	plan := planInvisible(7, prefixes(t, "192.168.0.0/16", "fe80::/10"), []uint16{8080})

	if len(plan) == 0 {
		t.Fatal("the plan is empty, so it proves nothing")
	}
	for _, filter := range plan {
		if !filter.Inbound {
			t.Errorf("%q acts on what the machine sends", filter.Name)
		}
	}
}

func TestInvisibilityRefusesTheLocalNetworkAndPermitsAboveIt(t *testing.T) {
	plan := planInvisible(7, prefixes(t, "192.168.0.0/16", "fe80::/10"), []uint16{8080})

	blocks := 0
	for _, filter := range plan {
		if !filter.Permit {
			blocks++
			if filter.Match != matchNetwork {
				t.Errorf("%q blocks more than the local network", filter.Name)
			}
			continue
		}
		if filter.Weight <= weightBlockEverything {
			t.Errorf("%q permits at weight %d, the block sits at %d",
				filter.Name, filter.Weight, weightBlockEverything)
		}
	}
	if blocks != 2 {
		t.Errorf("%d blocks for two families, want 2", blocks)
	}
}

// The tunnel's subnet is private, and the devices behind the server reach the
// machine through it.
func TestInvisibilityLetsTheTunnelIn(t *testing.T) {
	if got := count(planInvisible(9, prefixes(t, "10.0.0.0/8", "fc00::/7"), nil), matchTunnel); got != 2 {
		t.Errorf("the adapter is permitted %d times, want both families", got)
	}
	if got := count(planInvisible(0, prefixes(t, "10.0.0.0/8"), nil), matchTunnel); got != 0 {
		t.Errorf("%d permits for an adapter that does not exist", got)
	}
}

func TestInvisibilityKeepsTheLinkAlive(t *testing.T) {
	plan := planInvisible(1, prefixes(t, "192.168.0.0/16", "fe80::/10"), nil)

	for _, match := range []blockMatch{matchDHCP, matchDHCPServer, matchDHCPv6, matchLocalTraffic} {
		if count(plan, match) == 0 {
			t.Errorf("nothing of match %d passes", match)
		}
	}
	if count(plan, matchNDP) == 0 {
		t.Error("neighbour discovery is refused")
	}
}

func TestInvisibilityExceptsOnlyTheNamedPorts(t *testing.T) {
	plan := planInvisible(1, prefixes(t, "192.168.0.0/16"), []uint16{8080, 8443})

	if got := count(plan, matchLocalPorts); got != 1 {
		t.Fatalf("%d port permits for one family, want 1", got)
	}
	for _, filter := range plan {
		if filter.Match == matchLocalPorts && len(filter.Ports) != 2 {
			t.Errorf("%q names %v", filter.Name, filter.Ports)
		}
	}
	if got := count(planInvisible(1, prefixes(t, "192.168.0.0/16"), nil), matchLocalPorts); got != 0 {
		t.Errorf("%d port permits with no port named", got)
	}
}

func TestInvisibilityWithoutALocalNetworkIsEmpty(t *testing.T) {
	if plan := planInvisible(1, nil, []uint16{8080}); len(plan) != 0 {
		t.Fatalf("%d filters with no local network", len(plan))
	}
	if got := len(planInvisible(1, prefixes(t, "192.168.0.0/16"), nil)); got == 0 {
		t.Fatal("one family left nothing")
	}
	for _, filter := range planInvisible(1, prefixes(t, "192.168.0.0/16"), nil) {
		if filter.Family != familyV4 {
			t.Errorf("%q reached IPv6 with nothing of that family", filter.Name)
		}
	}
}
