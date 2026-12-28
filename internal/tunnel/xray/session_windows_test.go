package xray

import (
	"net/netip"
	"testing"

	"verqis-service/internal/route"
)

func boundIndex() uint32 {
	if way := current.Load().pointed(); way != nil {
		return way.index
	}
	return 0
}

func TestASessionTakesOnlyItsOwnBindingDown(t *testing.T) {
	first, err := bindOutgoingTo(&dialWay{index: 7})
	if err != nil {
		t.Fatalf("the first session could not bind: %v", err)
	}
	second, err := bindOutgoingTo(&dialWay{index: 9})
	if err != nil {
		t.Fatalf("the second session could not bind: %v", err)
	}

	release(first)
	if got := boundIndex(); got != 9 {
		t.Errorf("interface = %d, want the one the newer session bound", got)
	}

	release(second)
	if got := boundIndex(); got != 0 {
		t.Errorf("interface = %d, want none once the last session is gone", got)
	}
}

// A hop raised beside a running entry that fails after binding hands the dials
// back to the running one, which goes on following the uplink.
func TestAFailedNeighbourLeavesTheRunningEntryItsBinding(t *testing.T) {
	running, err := bindOutgoingTo(&dialWay{index: 7})
	if err != nil {
		t.Fatalf("the running entry could not bind: %v", err)
	}
	defer release(running)
	entry := &Entry{uplink: running, endpoint: netip.MustParseAddr("203.0.113.20")}

	failed, err := bindOutgoingTo(&dialWay{index: 9})
	if err != nil {
		t.Fatalf("the new entry could not bind: %v", err)
	}
	_ = entry.BindSocketToInterface4(11, false)
	release(failed)

	if got := boundIndex(); got != 11 {
		t.Errorf("interface = %d, want the running entry's latest", got)
	}
	_ = entry.BindSocketToInterface4(12, false)
	if got := boundIndex(); got != 12 {
		t.Errorf("interface = %d after the uplink moved, want 12", got)
	}
}

func TestADialToARangeAnotherVPNCarriesLeavesByThatVPN(t *testing.T) {
	way := &dialWay{index: 7, routes: route.Physical{Routes: []route.ForeignRoute{{
		Prefix: netip.MustParsePrefix("100.68.0.0/16"),
		Way:    route.Way{LUID: 55, NextHop: netip.IPv4Unspecified()},
		Index:  21,
	}}}}

	for address, want := range map[string]uint32{
		"100.68.3.4:22":          21,
		"[::ffff:100.68.3.4]:22": 21,
		"203.0.113.9:443":        7,
		"example.com:443":        7,
	} {
		if got := way.indexFor(address); got != want {
			t.Errorf("%s leaves by %d, want %d", address, got, want)
		}
	}
}

func TestADialToANetworkBehindAGatewayLeavesByTheGatewaysAdapter(t *testing.T) {
	way := &dialWay{index: 7, routes: route.Physical{
		Routes: []route.ForeignRoute{{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Index: 21}},
		Connected: []route.Subnet{
			{Prefix: netip.MustParsePrefix("192.168.10.0/24"), LUID: 30, Index: 12},
		},
		LocalRoutes: []route.LocalRoute{
			{Network: netip.MustParsePrefix("10.50.0.0/16"), Gateway: netip.MustParseAddr("192.168.10.1")},
			{Network: netip.MustParsePrefix("10.60.0.0/16"), Gateway: netip.MustParseAddr("172.31.0.1")},
		},
	}}

	for address, want := range map[string]uint32{
		"10.50.3.4:22": 12,
		"10.60.3.4:22": 21,
		"10.70.3.4:22": 21,
	} {
		if got := way.indexFor(address); got != want {
			t.Errorf("%s leaves by %d, want %d", address, got, want)
		}
	}
}

func TestADialToTheDoorOfAFirstHopIsPinnedToNoInterface(t *testing.T) {
	way := &dialWay{index: 7}

	for address, want := range map[string]uint32{
		"127.0.0.1:24680":   0,
		"[::1]:24680":       0,
		"203.0.113.9:51820": 7,
	} {
		if got := way.indexFor(address); got != want {
			t.Errorf("%s leaves by %d, want %d", address, got, want)
		}
	}
}

func TestAFirstHopsDialsFollowTheUplinkOfItsServersFamily(t *testing.T) {
	claim, err := bindOutgoingTo(&dialWay{index: 7})
	if err != nil {
		t.Fatalf("the entry could not bind: %v", err)
	}
	defer release(claim)
	entry := &Entry{uplink: claim, endpoint: netip.MustParseAddr("203.0.113.20")}

	_ = entry.BindSocketToInterface6(12, false)
	if got := boundIndex(); got != 7 {
		t.Errorf("interface = %d after the other family moved, want 7", got)
	}
	_ = entry.BindSocketToInterface4(9, false)
	if got := boundIndex(); got != 9 {
		t.Errorf("interface = %d, want 9", got)
	}
	_ = entry.BindSocketToInterface4(0, true)
	if got := boundIndex(); got != 9 {
		t.Errorf("interface = %d with no way out, want the last one kept", got)
	}
}

func TestAFirstHopRaisedBesideAnXraySessionLeavesPastItsAdapter(t *testing.T) {
	const session, uplink = 55, 7
	server := netip.MustParseAddr("203.0.113.20")
	read := func(exclude uint64) (route.Physical, error) {
		physical := route.Physical{V4: route.Gateway{LUID: uplink, Index: uplink, NextHop: netip.MustParseAddr("192.168.1.1")}}
		if exclude != session {
			for _, half := range route.SplitDefault() {
				physical.Routes = append(physical.Routes, route.ForeignRoute{Prefix: half, Way: route.Way{LUID: session}, Index: 21})
			}
		}
		return physical, nil
	}

	way, err := entryWay(&Config{Endpoint: server}, session, read)
	if err != nil {
		t.Fatalf("no way to the first hop: %v", err)
	}
	if got := way.indexFor("203.0.113.20:443"); got != uplink {
		t.Fatalf("the first hop is dialled through #%d, want #%d", got, uplink)
	}

	claim, err := bindOutgoingTo(way)
	if err != nil {
		t.Fatalf("the entry could not bind: %v", err)
	}
	defer release(claim)
	entry := &Entry{uplink: claim, endpoint: server, routes: way.routes}
	_ = entry.BindSocketToInterface4(9, false)
	if got := claim.pointed().indexFor("203.0.113.20:443"); got != 9 {
		t.Errorf("the first hop is dialled through #%d after the uplink moved, want #9", got)
	}
}
