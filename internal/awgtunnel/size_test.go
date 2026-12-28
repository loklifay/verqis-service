package awgtunnel

import (
	"net/netip"
	"testing"
)

func TestAFullPacketFitsTheUplinkWithItsOuterHeadersAndJunk(t *testing.T) {
	v4, v6 := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")
	for _, c := range []struct {
		uplink int
		server netip.Addr
		junk   uint16
		want   int
	}{
		{1492, v4, 0, 1420},
		{1492, v4, 12, 1420},
		{1492, v4, 32, 1400},
		{1492, v6, 0, 1412},
		{1492, v6, 12, 1400},
		{1492, v6, 32, 1380},
		{1500, v4, 0, 1420},
		{1500, v4, 12, 1420},
		{1500, v4, 32, 1408},
		{1500, v6, 0, 1420},
		{1500, v6, 12, 1408},
		{1500, v6, 32, 1388},
		{9000, v4, 0, 1420},
		{9000, v4, 12, 1420},
		{9000, v4, 32, 1420},
		{9000, v6, 0, 1420},
		{9000, v6, 12, 1420},
		{9000, v6, 32, 1420},
	} {
		cost := PacketCost(c.server, c.junk)
		got := SessionMTU(c.uplink, cost, true)
		if got != c.want {
			t.Errorf("uplink %d towards %v with S4 %d: %d, want %d", c.uplink, c.server, c.junk, got, c.want)
		}
		if got+cost > c.uplink {
			t.Errorf("uplink %d towards %v with S4 %d: a packet of %d", c.uplink, c.server, c.junk, got+cost)
		}
	}
}

func TestAServerNotKnownYetCostsAsMuchAsAnIPv6One(t *testing.T) {
	if got, want := PacketCost(netip.Addr{}, 12), PacketCost(netip.MustParseAddr("2001:db8::7"), 12); got != want {
		t.Errorf("cost %d, want %d", got, want)
	}
	if got, want := PacketCost(netip.MustParseAddr("::ffff:198.51.100.7"), 0), 60; got != want {
		t.Errorf("an IPv4 server in its mapped form costs %d, want %d", got, want)
	}
}

func TestANarrowUplinkLeavesTheMinimumOfTheTunnelsFamilies(t *testing.T) {
	if got := SessionMTU(600, 80, false); got != 576 {
		t.Errorf("IPv4 alone: %d, want 576", got)
	}
	if got := SessionMTU(1300, 80, true); got != 1280 {
		t.Errorf("with IPv6: %d, want 1280", got)
	}
}
