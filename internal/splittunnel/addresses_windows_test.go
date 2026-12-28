package splittunnel

import (
	"net/netip"
	"testing"
)

func TestAPairOutlivesTheNetworkUnderTheTunnel(t *testing.T) {
	tunnel := Addresses{TunnelV4: netip.MustParseAddr("10.8.1.2"), TunnelV6: netip.MustParseAddr("fd00::2")}
	with := func(v4, v6 string) Addresses {
		pair := tunnel
		if v4 != "" {
			pair.InternetV4 = netip.MustParseAddr(v4)
		}
		if v6 != "" {
			pair.InternetV6 = netip.MustParseAddr(v6)
		}
		return pair
	}
	for _, entry := range []struct {
		name      string
		now, seen Addresses
		want      Addresses
	}{
		{"a network in place", with("192.168.0.213", ""), with("10.0.0.5", "2001:db8::a"), with("192.168.0.213", "")},
		{"a network gone", tunnel, with("192.168.0.213", "2001:db8::a"), with("192.168.0.213", "2001:db8::a")},
		{"a session raised with no network", tunnel, Addresses{}, with("192.0.2.1", "")},
		{"a network of IPv6 alone", with("", "2001:db8::b"), with("192.168.0.213", "2001:db8::a"),
			with("192.168.0.213", "2001:db8::b")},
	} {
		got := entry.now.throughOutage(entry.seen)
		if got != entry.want {
			t.Errorf("%s: %+v, want %+v", entry.name, got, entry.want)
		}
		if _, err := AddressBlob(got); err != nil {
			t.Errorf("%s: the driver's blob refuses the pair: %v", entry.name, err)
		}
	}
}

// The network going away asks nothing of the driver, in either mode.
func TestALostNetworkLeavesThePolicyInTheDriver(t *testing.T) {
	chosen := []string{`C:\Windows\notepad.exe`}
	offline := Addresses{TunnelV4: addressesBefore.TunnelV4}
	for name, side := range map[string]func(Addresses) Addresses{
		"exclude": func(pair Addresses) Addresses { return pair },
		"include": Addresses.Inverted,
	} {
		manager := &Manager{driver: &fakeDriver{state: StateRunning}, session: true, seen: addressesBefore}
		if _, err := manager.configureLocked(side(addressesBefore), chosen); err != nil {
			t.Fatalf("%s: the policy was refused: %v", name, err)
		}

		if !manager.holdsLocked(side(offline.throughOutage(manager.seen)), chosen) {
			t.Errorf("%s: the policy is rebuilt for a network that went away", name)
		}
	}
}
