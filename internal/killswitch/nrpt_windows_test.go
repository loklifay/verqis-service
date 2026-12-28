package killswitch

import (
	"net/netip"
	"testing"
)

func TestTheNameRuleNamesEachResolverOnceInOrder(t *testing.T) {
	got := nrptServers([]netip.Addr{
		netip.MustParseAddr("10.8.1.2"),
		netip.MustParseAddr("::ffff:10.8.1.2"),
		{},
		netip.MustParseAddr("fd00::53"),
		netip.MustParseAddr("1.1.1.1"),
	})

	if want := "10.8.1.2;fd00::53;1.1.1.1"; got != want {
		t.Errorf("servers %q, want %q", got, want)
	}
}
