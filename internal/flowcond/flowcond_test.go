package flowcond

import (
	"slices"
	"testing"
)

func TestAConditionIsReadAsTheClientWritesIt(t *testing.T) {
	for _, test := range []struct {
		network, ports string
		want           Condition
	}{
		{"", "", Condition{}},
		{"tcp", "", Condition{Protocol: TCP}},
		{"udp", "443", Condition{Protocol: UDP, Ports: "443"}},
		{"", "443,6881-6889", Condition{Ports: "443,6881-6889"}},
		{"udp", "1-65535", Condition{Protocol: UDP, Ports: "1-65535"}},
	} {
		got, err := Parse(test.network, test.ports)
		if err != nil {
			t.Errorf("Parse(%q, %q): %v", test.network, test.ports, err)
			continue
		}
		if got != test.want {
			t.Errorf("Parse(%q, %q) = %+v, want %+v", test.network, test.ports, got, test.want)
		}
	}
}

func TestAConditionThatDoesNotReadIsAnError(t *testing.T) {
	for _, test := range []struct{ network, ports string }{
		{"quic", ""},
		{"TCP", ""},
		{"udp", "0"},
		{"udp", "65536"},
		{"udp", "443 "},
		{"udp", " 443"},
		{"udp", "443,"},
		{"udp", ",443"},
		{"udp", "6889-6881"},
		{"udp", "6881-"},
		{"udp", "-6881"},
		{"udp", "+443"},
		{"udp", "https"},
		{"udp", "1-2-3"},
	} {
		if got, err := Parse(test.network, test.ports); err == nil {
			t.Errorf("Parse(%q, %q) = %+v, want an error", test.network, test.ports, got)
		}
	}
}

func TestAConditionHoldsItsProtocolAndPorts(t *testing.T) {
	quic := Condition{Protocol: UDP, Ports: "443"}
	torrent := Condition{Ports: "443,6881-6889"}
	for _, test := range []struct {
		when     Condition
		protocol uint8
		port     uint16
		want     bool
	}{
		{quic, UDP, 443, true},
		{quic, TCP, 443, false},
		{quic, UDP, 444, false},
		{torrent, TCP, 6881, true},
		{torrent, UDP, 6889, true},
		{torrent, UDP, 6890, false},
		{torrent, TCP, 443, true},
		{Condition{Protocol: TCP}, TCP, 1, true},
		{Condition{Protocol: TCP}, UDP, 1, false},
		// An echo carries no port, whatever stands in its place.
		{Condition{}, 1, 443, false},
		{torrent, 1, 443, false},
	} {
		if got := test.when.Holds(test.protocol, test.port); got != test.want {
			t.Errorf("%v holds %d/%d = %t, want %t", test.when, test.protocol, test.port, got, test.want)
		}
	}
}

func TestAConditionWithoutAProtocolHoldsBoth(t *testing.T) {
	if got := (Condition{Ports: "443"}).Protocols(); !slices.Equal(got, []uint8{TCP, UDP}) {
		t.Errorf("protocols = %v, want TCP and UDP", got)
	}
	if got := (Condition{Protocol: UDP}).Protocols(); !slices.Equal(got, []uint8{UDP}) {
		t.Errorf("protocols = %v, want UDP", got)
	}
}

func TestTheRangesOfAConditionAreItsList(t *testing.T) {
	got := Condition{Ports: "443,6881-6889"}.Ranges()
	want := []Range{{From: 443, To: 443}, {From: 6881, To: 6889}}
	if !slices.Equal(got, want) {
		t.Errorf("ranges = %v, want %v", got, want)
	}
	if got := (Condition{Protocol: TCP}).Ranges(); got != nil {
		t.Errorf("ranges of any port = %v, want none", got)
	}
}
