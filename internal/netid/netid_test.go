package netid

import (
	"encoding/json"
	"net/netip"
	"testing"
)

func prefixes(t *testing.T, spellings ...string) []netip.Prefix {
	t.Helper()
	parsed := make([]netip.Prefix, 0, len(spellings))
	for _, spelling := range spellings {
		prefix, err := netip.ParsePrefix(spelling)
		if err != nil {
			t.Fatalf("could not parse %q: %v", spelling, err)
		}
		parsed = append(parsed, prefix)
	}
	return parsed
}

func addr(t *testing.T, spelling string) netip.Addr {
	t.Helper()
	if spelling == "" {
		return netip.Addr{}
	}
	parsed, err := netip.ParseAddr(spelling)
	if err != nil {
		t.Fatalf("could not parse %q: %v", spelling, err)
	}
	return parsed
}

func TestTheSubnetIsWhatIsRemembered(t *testing.T) {
	fingerprint := Of(
		TransportWiFi,
		prefixes(t, "192.168.1.37/24"),
		addr(t, "192.168.1.1"),
	)

	if fingerprint.Subnet != "192.168.1.0/24" {
		t.Errorf("subnet = %q, want 192.168.1.0/24", fingerprint.Subnet)
	}
	if fingerprint.Gateway != "192.168.1.1" {
		t.Errorf("gateway = %q, want 192.168.1.1", fingerprint.Gateway)
	}
}

func TestTheTransportTellsTwoNetworksApart(t *testing.T) {
	addresses := prefixes(t, "10.0.0.5/24")
	gateway := addr(t, "10.0.0.1")

	wireless := Of(TransportWiFi, addresses, gateway)
	wired := Of(TransportEthernet, addresses, gateway)

	if wireless == wired {
		t.Fatalf("the wire and the Wi-Fi produced one fingerprint: %v", wired)
	}
}

func TestIPv4IsPreferredOverTheOtherFamily(t *testing.T) {
	fingerprint := Of(
		TransportEthernet,
		prefixes(t, "2001:db8::5/64", "192.168.8.20/22"),
		addr(t, "192.168.8.1"),
	)

	if fingerprint.Subnet != "192.168.8.0/22" {
		t.Errorf("subnet = %q, want 192.168.8.0/22", fingerprint.Subnet)
	}
}

func TestAGatewayOfTheOtherFamilyIsDropped(t *testing.T) {
	fingerprint := Of(
		TransportEthernet,
		prefixes(t, "192.168.1.5/24"),
		addr(t, "fe80::1"),
	)

	if fingerprint.Gateway != "" {
		t.Errorf("gateway = %q, want none", fingerprint.Gateway)
	}
	if fingerprint.Subnet != "192.168.1.0/24" {
		t.Errorf("subnet = %q, want 192.168.1.0/24", fingerprint.Subnet)
	}
}

func TestAnOnLinkDefaultRouteHasNoGateway(t *testing.T) {
	fingerprint := Of(
		TransportEthernet,
		prefixes(t, "192.168.1.5/24"),
		addr(t, "0.0.0.0"),
	)

	if fingerprint.Gateway != "" {
		t.Errorf("gateway = %q, want none", fingerprint.Gateway)
	}
}

func TestAMobileNetworkIsItsTransportAndNothingElse(t *testing.T) {
	fingerprint := Of(
		TransportCellular,
		prefixes(t, "10.140.3.7/30"),
		addr(t, "10.140.3.1"),
	)

	if !fingerprint.Known() {
		t.Fatal("a mobile network was not recognised at all")
	}
	if fingerprint.Subnet != "" || fingerprint.Gateway != "" {
		t.Errorf("fingerprint = %v, want the transport alone", fingerprint)
	}
}

// PPPoE takes another address on every dial: a subnet of it would lose a
// trusted line on the next reconnect.
func TestAPointToPointLinkIsOneNetworkWhateverAddressADialBrings(t *testing.T) {
	link := Link{Transport: TransportOther, PointToPoint: true}
	first := link.fingerprint(prefixes(t, "95.24.7.13/32"), addr(t, "0.0.0.0"))
	second := link.fingerprint(prefixes(t, "176.59.40.2/32"), addr(t, "10.0.0.1"))

	if !first.Known() || first != second {
		t.Errorf("dials read as %v and %v, want one network", first, second)
	}
	if first.Subnet != "" || first.Gateway != "" {
		t.Errorf("fingerprint = %v, want the transport alone", first)
	}
}

func TestAnInterfaceWithNothingRoutableIsNotANetwork(t *testing.T) {
	for name, addresses := range map[string][]netip.Prefix{
		"nothing at all": nil,
		"loopback":       prefixes(t, "127.0.0.1/8"),
		"link local":     prefixes(t, "fe80::a1/64"),
	} {
		if fingerprint := Of(TransportEthernet, addresses, netip.Addr{}); fingerprint.Known() {
			t.Errorf("%s produced %v, want nothing", name, fingerprint)
		}
	}
}

func TestAnIPv6OnlyNetworkIsRecognisedByItsPrefix(t *testing.T) {
	fingerprint := Of(
		TransportEthernet,
		prefixes(t, "fe80::a1/64", "2001:db8:1:2::20/64"),
		addr(t, "2001:db8:1:2::1"),
	)

	if fingerprint.Subnet != "2001:db8:1:2::/64" {
		t.Errorf("subnet = %q, want 2001:db8:1:2::/64", fingerprint.Subnet)
	}
	if fingerprint.Gateway != "2001:db8:1:2::1" {
		t.Errorf("gateway = %q, want the router", fingerprint.Gateway)
	}
}

func TestTheDocumentIsTheOneTheClientWrites(t *testing.T) {
	encoded, err := json.Marshal(Network{
		Fingerprint: Of(
			TransportWiFi,
			prefixes(t, "192.168.1.37/24"),
			addr(t, "192.168.1.1"),
		),
		Name: "Home",
	})
	if err != nil {
		t.Fatalf("could not encode: %v", err)
	}

	const want = `{"transport":"wifi","subnet":"192.168.1.0/24","gateway":"192.168.1.1","name":"Home"}`
	if string(encoded) != want {
		t.Errorf("encoded = %s, want %s", encoded, want)
	}
}

// The client reads an absent name as none and an empty one as a network called
// nothing.
func TestANetworkWithoutANameCarriesNoKeyForOne(t *testing.T) {
	encoded, err := json.Marshal(Network{
		Fingerprint: Of(TransportCellular, nil, netip.Addr{}),
	})
	if err != nil {
		t.Fatalf("could not encode: %v", err)
	}

	if string(encoded) != `{"transport":"cellular"}` {
		t.Errorf("encoded = %s, want the transport alone", encoded)
	}
}

func TestNothingRecognisedIsTheZeroValue(t *testing.T) {
	var network Network
	if network.Known() {
		t.Error("the zero value claims to recognise a network")
	}
	if network.String() != "no network" {
		t.Errorf("String() = %q", network.String())
	}
}
