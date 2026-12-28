package route

import (
	"net/netip"
	"testing"
)

func TestRoutesSortByDestinationThenMetric(t *testing.T) {
	found := []Route{
		{Destination: mustPrefix(t, "::/0"), Metric: 1},
		{Destination: mustPrefix(t, "10.0.0.0/8"), Metric: 5},
		{Destination: mustPrefix(t, "0.0.0.0/0"), Metric: 25},
		{Destination: mustPrefix(t, "0.0.0.0/0"), Metric: 5},
		{Destination: mustPrefix(t, "10.0.0.0/24"), Metric: 5},
	}
	sortRoutes(found)

	want := []string{"0.0.0.0/0", "0.0.0.0/0", "10.0.0.0/8", "10.0.0.0/24", "::/0"}
	for index, route := range found {
		if got := route.Destination.String(); got != want[index] {
			t.Errorf("row %d is %s, want %s", index, got, want[index])
		}
	}
	if found[0].Metric != 5 {
		t.Errorf("the cheaper default route is second, metric %d", found[0].Metric)
	}
}

func TestInterfacesSortTheirOwnAddresses(t *testing.T) {
	found := []Interface{
		{
			Name: "Wi-Fi",
			Addresses: []netip.Prefix{
				mustPrefix(t, "fe80::1/64"),
				mustPrefix(t, "192.168.1.5/24"),
			},
			Resolvers: []netip.Addr{
				netip.MustParseAddr("fe80::1"),
				netip.MustParseAddr("192.168.1.1"),
			},
		},
		{Name: "Verqis"},
	}
	sortInterfaces(found)

	if found[0].Name != "Verqis" {
		t.Errorf("the first adapter is %q", found[0].Name)
	}
	addresses := found[1].Addresses
	if addresses[0].String() != "192.168.1.5/24" || addresses[1].String() != "fe80::1/64" {
		t.Errorf("the addresses are %v", addresses)
	}
	if found[1].Resolvers[0].String() != "192.168.1.1" {
		t.Errorf("the resolvers are %v", found[1].Resolvers)
	}
}

func TestBoilerplateRoutesAreLeftOut(t *testing.T) {
	dropped := []string{"224.0.0.0/4", "ff00::/8", "255.255.255.255/32"}
	for _, text := range dropped {
		if !boilerplate(mustPrefix(t, text)) {
			t.Errorf("%s is kept", text)
		}
	}
	kept := []string{"0.0.0.0/0", "::/0", "192.168.1.0/24", "fe80::/64"}
	for _, text := range kept {
		if boilerplate(mustPrefix(t, text)) {
			t.Errorf("%s is dropped", text)
		}
	}
}

func TestPlaceholderResolversAreLeftOut(t *testing.T) {
	dropped := []string{"fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"}
	for _, text := range dropped {
		if answersNames(netip.MustParseAddr(text)) {
			t.Errorf("%s is kept", text)
		}
	}
	kept := []string{"8.8.8.8", "192.168.1.1", "2001:4860:4860::8888", "fe80::1", "fd00::1"}
	for _, text := range kept {
		if !answersNames(netip.MustParseAddr(text)) {
			t.Errorf("%s is dropped", text)
		}
	}
}

// Reads the real machine, where a loopback is always up.
func TestInterfacesFindTheLoopback(t *testing.T) {
	found, err := Interfaces()
	if err != nil {
		t.Fatalf("the interface table: %v", err)
	}
	for _, entry := range found {
		for _, address := range entry.Addresses {
			if address.Addr().IsLoopback() {
				return
			}
		}
	}
	t.Errorf("no adapter carries a loopback address, %d found", len(found))
}

func TestRoutesReadTheTable(t *testing.T) {
	found, err := Routes()
	if err != nil {
		t.Fatalf("the routing table: %v", err)
	}
	if len(found) == 0 {
		t.Fatal("the machine has no routes at all")
	}
	for _, route := range found {
		if !route.Destination.IsValid() {
			t.Errorf("a row with no destination: %+v", route)
		}
	}
}
