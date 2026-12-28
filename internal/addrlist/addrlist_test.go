package addrlist

import (
	"net/netip"
	"testing"
)

func TestWhatCannotBeReadIsDropped(t *testing.T) {
	parsed := Parse([]string{"1.1.1.1", "not an address", "", "2606:4700::1111"})
	if len(parsed) != 2 {
		t.Fatalf("parsed = %v, want the two that are addresses", parsed)
	}
	if parsed[0] != netip.MustParseAddr("1.1.1.1") {
		t.Errorf("first = %v, want 1.1.1.1", parsed[0])
	}
	if parsed[1] != netip.MustParseAddr("2606:4700::1111") {
		t.Errorf("second = %v, want 2606:4700::1111", parsed[1])
	}
}

func TestAPrefixLengthNamesTheAddress(t *testing.T) {
	parsed := Parse([]string{" 10.8.1.6/32 ", "fd00::2/128"})
	if len(parsed) != 2 || parsed[0] != netip.MustParseAddr("10.8.1.6") ||
		parsed[1] != netip.MustParseAddr("fd00::2") {
		t.Errorf("parsed = %v, want the two addresses without their prefixes", parsed)
	}
}

func TestTheTwoSpellingsOfOneAddressAreOne(t *testing.T) {
	parsed := Parse([]string{"::ffff:1.1.1.1"})
	if len(parsed) != 1 || !parsed[0].Is4() {
		t.Fatalf("parsed = %v, want an IPv4 address", parsed)
	}
	if parsed[0] != netip.MustParseAddr("1.1.1.1") {
		t.Errorf("parsed = %v, want 1.1.1.1", parsed[0])
	}
}

func TestOneFieldCanCarrySeveralAddresses(t *testing.T) {
	parsed := Split("1.1.1.1, 8.8.8.8 ,")
	if len(parsed) != 2 || parsed[0] != netip.MustParseAddr("1.1.1.1") ||
		parsed[1] != netip.MustParseAddr("8.8.8.8") {
		t.Errorf("parsed = %v, want both resolvers", parsed)
	}
}
