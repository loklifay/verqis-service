package netid

import (
	"net/netip"
	"slices"
	"testing"

	"verqis-service/internal/route"
)

func TestEachInterfaceIsTriedOnceInTheOrderItLeadsOut(t *testing.T) {
	found := interfacesOf([]route.Gateway{
		{LUID: 9, NextHop: addr(t, "192.168.1.1")},
		{LUID: 7, NextHop: addr(t, "10.0.0.1")},
		{LUID: 9, NextHop: addr(t, "192.168.1.254")},
		{LUID: 3, NextHop: addr(t, "2001:db8::1")},
		{LUID: 7, NextHop: addr(t, "2001:db8::2")},
	})

	want := []uint64{9, 7, 3}
	if len(found) != len(want) {
		t.Fatalf("interfaces = %v, want %d of them", found, len(want))
	}
	for index, luid := range want {
		if found[index].LUID != luid {
			t.Errorf("interface %d is %#x, want %#x", index, found[index].LUID, luid)
		}
	}
	if found[0].NextHop != addr(t, "192.168.1.1") {
		t.Errorf("gateway = %v, want the first way out's", found[0].NextHop)
	}
}

func TestTheGatewayIsTheIPv4NextHopWhereThereIsOne(t *testing.T) {
	for name, waysOut := range map[string][]route.Gateway{
		"IPv6 listed first": {
			{LUID: 7, NextHop: addr(t, "fe80::1")},
			{LUID: 7, NextHop: addr(t, "192.168.1.1")},
		},
		"on-link IPv4 route": {
			{LUID: 7, NextHop: addr(t, "0.0.0.0")},
			{LUID: 7, NextHop: addr(t, "192.168.1.1")},
		},
	} {
		if found := interfacesOf(waysOut); found[0].NextHop != addr(t, "192.168.1.1") {
			t.Errorf("%s: gateway = %v, want 192.168.1.1", name, found[0].NextHop)
		}
	}
}

func TestAnInterfaceWithoutAnIPv4NextHopKeepsTheOtherFamily(t *testing.T) {
	found := interfacesOf([]route.Gateway{
		{LUID: 7, NextHop: addr(t, "0.0.0.0")},
		{LUID: 7, NextHop: addr(t, "fe80::1")},
	})

	if found[0].NextHop != addr(t, "fe80::1") {
		t.Errorf("gateway = %v, want fe80::1", found[0].NextHop)
	}
}

func TestTheAddressesComeIPv4FirstThenByAddress(t *testing.T) {
	addresses := sortedAddresses(prefixes(t,
		"fe80::a1/64", "192.168.8.20/22", "2001:db8::5/64", "10.0.0.5/24",
	))

	want := []string{"10.0.0.5/24", "192.168.8.20/22", "2001:db8::5/64", "fe80::a1/64"}
	for index, spelling := range want {
		if addresses[index] != netip.MustParsePrefix(spelling) {
			t.Errorf("address %d is %v, want %s", index, addresses[index], spelling)
		}
	}
}

func TestOnlyARecognisedWiFiNetworkIsAskedItsName(t *testing.T) {
	asked := 0
	ssid := func(name string) func() string {
		return func() string {
			asked++
			return name
		}
	}
	gateway := addr(t, "192.168.1.1")

	if network := identified(Link{Transport: TransportEthernet}, prefixes(t, "192.168.1.20/24"), gateway, ssid("home")); network.Name != "" || !network.Known() {
		t.Errorf("Ethernet = %+v, want known and unnamed", network)
	}
	if network := identified(Link{Transport: TransportWiFi}, nil, gateway, ssid("home")); network.Known() {
		t.Errorf("Wi-Fi without an address = %+v, want unknown", network)
	}
	if asked != 0 {
		t.Errorf("the name was read %d times for networks that carry none", asked)
	}

	unnamed := identified(Link{Transport: TransportWiFi}, prefixes(t, "192.168.1.20/24"), gateway, ssid(""))
	if !unnamed.Known() || unnamed.Name != "" {
		t.Errorf("Wi-Fi with an unreadable name = %+v, want known and unnamed", unnamed)
	}
	named := identified(Link{Transport: TransportWiFi}, prefixes(t, "192.168.1.20/24"), gateway, ssid("home"))
	if named.Fingerprint != unnamed.Fingerprint || named.Name != "home" {
		t.Errorf("Wi-Fi = %+v, want %+v named home", named, unnamed.Fingerprint)
	}
}

// A TAP adapter calls itself Ethernet, what gives it away is that its routes
// take most of the public space.
func TestAnotherVPNIsNoNetworkWhateverItsAdapterCallsItself(t *testing.T) {
	const (
		vpn     = 5
		cable   = 2
		virtual = 4
		radio   = 3
	)
	transports := map[uint64]Transport{vpn: TransportEthernet, cable: TransportEthernet, radio: TransportWiFi}
	linkOf := func(luid uint64) (Link, bool) {
		transport, carries := transports[luid]
		return Link{Transport: transport}, carries
	}

	found := carriersOf(
		[]route.Gateway{{LUID: vpn, Index: vpn}, {LUID: cable, Index: cable}, {LUID: virtual, Index: virtual}, {LUID: radio, Index: radio}},
		[]route.Capture{{Index: vpn, IPv4: true}},
		linkOf,
	)

	want := []Carrier{
		{Gateway: route.Gateway{LUID: cable, Index: cable}, Transport: TransportEthernet},
		{Gateway: route.Gateway{LUID: radio, Index: radio}, Transport: TransportWiFi},
	}
	if !slices.Equal(found, want) {
		t.Errorf("carriers = %v, want %v", found, want)
	}
}
