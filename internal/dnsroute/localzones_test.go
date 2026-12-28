package dnsroute

import (
	"net/netip"
	"slices"
	"testing"

	"verqis.local/netkit/localnet"
)

func TestOnlyResolversOfTheMachineOrTheLocalNetworkAnswerLocalNames(t *testing.T) {
	zones := localnet.NewZones(
		[]netip.Prefix{
			netip.MustParsePrefix("172.16.0.0/12"),
			netip.MustParsePrefix("192.168.0.0/16"),
			netip.MustParsePrefix("fe80::/10"),
		},
		[]netip.Prefix{netip.MustParsePrefix("172.29.172.254/32")},
	)
	resolvers := []upstreamAddress{
		{address: "192.168.0.1:53", local: true},
		{address: "8.8.8.8:53", local: true},
		{address: "127.0.0.1:53"},
		{address: "172.29.172.254:53", local: true},
		{address: "[fe80::1%eth0]:53", local: true},
		{address: "[2001:4860:4860::8888]:53", local: true},
	}

	var kept []string
	for _, resolver := range answerersOf(zones, resolvers) {
		kept = append(kept, resolver.address)
	}

	want := []string{"192.168.0.1:53", "127.0.0.1:53", "[fe80::1%eth0]:53"}
	if !slices.Equal(kept, want) {
		t.Errorf("kept %v, want %v", kept, want)
	}
}
