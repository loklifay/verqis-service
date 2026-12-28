package splittunnel

import (
	"net/netip"
	"testing"

	"verqis-service/internal/route"
)

func held(prefix string, luid uint64) route.ForeignRoute {
	return route.ForeignRoute{Prefix: netip.MustParsePrefix(prefix), Way: route.Way{LUID: luid}}
}

func TestOnlyAnAdapterHoldingWhatTheDriverRewritesIsUnreached(t *testing.T) {
	physical := route.Physical{
		V4: route.Gateway{LUID: 1},
		Routes: []route.ForeignRoute{
			held("203.0.113.0/24", 1),
			held("100.68.0.0/16", 2),
			held("10.20.0.0/16", 3),
			held("0.0.0.0/1", 4),
			held("198.51.100.0/24", 5),
			held("fd7a:115c:a1e0::/48", 6),
		},
	}
	interfaces := []route.Interface{
		{Name: "Wi-Fi", LUID: 1},
		{Name: "NetBird", LUID: 2},
		{Name: "vEthernet", LUID: 3},
		{Name: "WARP", LUID: 4},
		{Name: "Verqis", LUID: 5},
		{Name: "Tailscale", LUID: 6},
	}

	found := Unreached(physical, interfaces, func(entry route.Interface) bool { return entry.Name == "Verqis" })

	if len(found) != 1 || found[0].Name != "NetBird" {
		t.Fatalf("unreached %v, want the CGNAT VPN alone", found)
	}
}

func TestTheDriverRangesAreReadAsItReadsThem(t *testing.T) {
	for prefix, local := range map[string]bool{
		"192.168.137.0/24":    true,
		"172.31.0.0/16":       true,
		"172.32.0.0/16":       false,
		"100.64.0.0/10":       false,
		"fd7a:115c:a1e0::/48": true,
		"fc00::/8":            false,
		"10.0.0.0/7":          false,
	} {
		if got := isDriverLocal(netip.MustParsePrefix(prefix)); got != local {
			t.Errorf("%s read as local = %v, want %v", prefix, got, local)
		}
	}
}
