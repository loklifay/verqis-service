package apptraffic

import (
	"net/netip"
	"testing"
)

func TestOnlyLoopbackAndOneOwnAddressStayInside(t *testing.T) {
	for _, c := range []struct {
		one, other string
		inside     bool
	}{
		{"127.0.0.1", "127.0.0.1", true},
		{"127.0.0.53", "192.168.0.5", true},
		{"::1", "::1", true},
		{"::ffff:127.0.0.1", "::ffff:127.0.0.1", true},
		{"192.168.0.5", "192.168.0.5", true},
		{"10.8.0.2", "::ffff:10.8.0.2", true},
		{"192.168.0.1", "192.168.0.5", false},
		{"203.0.113.7", "10.8.0.2", false},
		{"2001:db8::7", "2001:db8::5", false},
	} {
		if got := staysInside(netip.MustParseAddr(c.one), netip.MustParseAddr(c.other)); got != c.inside {
			t.Errorf("%s and %s: %v, want %v", c.one, c.other, got, c.inside)
		}
	}
}
