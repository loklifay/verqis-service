package proxy

import (
	"math/rand/v2"
	"net/netip"
	"testing"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/flowcond"
)

func prefixes(t *testing.T, spellings ...string) []netip.Prefix {
	t.Helper()
	parsed := make([]netip.Prefix, 0, len(spellings))
	for _, spelling := range spellings {
		prefix, err := netip.ParsePrefix(spelling)
		if err != nil {
			t.Fatalf("could not read %q: %v", spelling, err)
		}
		parsed = append(parsed, prefix)
	}
	return parsed
}

func address(t *testing.T, spelling string) netip.Addr {
	t.Helper()
	parsed, err := netip.ParseAddr(spelling)
	if err != nil {
		t.Fatalf("could not read %q: %v", spelling, err)
	}
	return parsed
}

func TestTheNarrowerPrefixDecides(t *testing.T) {
	policy := Policy{
		Names:  dnsroute.Rules{Default: dnsroute.DirectionTunnel},
		Tunnel: prefixes(t, "172.29.172.254/32"),
		Bypass: prefixes(t, "172.16.0.0/12"),
	}

	if direction := policy.ForAddress(address(t, "172.29.172.254")); direction != dnsroute.DirectionTunnel {
		t.Errorf("the resolver went %q, want the tunnel", direction)
	}
	if direction := policy.ForAddress(address(t, "172.20.1.5")); direction != dnsroute.DirectionBypass {
		t.Errorf("the rest of the range went %q, want past the tunnel", direction)
	}
}

func TestARefusalOverrulesBothLists(t *testing.T) {
	policy := Policy{
		Names:   dnsroute.Rules{Default: dnsroute.DirectionBypass},
		Tunnel:  prefixes(t, "10.0.0.0/8"),
		Refused: prefixes(t, "10.1.2.0/24"),
	}

	if direction := policy.ForAddress(address(t, "10.1.2.3")); direction != dnsroute.DirectionBlock {
		t.Errorf("the refused address went %q, want nowhere", direction)
	}
}

func TestAnAddressNobodyNamedTakesTheDefault(t *testing.T) {
	policy := Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionBypass}}

	if direction := policy.ForAddress(address(t, "93.184.216.34")); direction != dnsroute.DirectionBypass {
		t.Errorf("an unnamed address went %q, want past the tunnel", direction)
	}
}

func TestAPrefixOfTheOtherFamilyCoversNothing(t *testing.T) {
	policy := Policy{
		Names:  dnsroute.Rules{Default: dnsroute.DirectionTunnel},
		Bypass: prefixes(t, "192.168.0.0/16"),
	}

	if direction := policy.ForAddress(address(t, "2606:4700::1111")); direction != dnsroute.DirectionTunnel {
		t.Errorf("an IPv6 address went %q, want the tunnel", direction)
	}
}

func TestARuleAboutTheNameAnswersOnItsOwn(t *testing.T) {
	policy := Policy{Names: dnsroute.NameRules([]dnsroute.Rule{
		{Kind: dnsroute.KindZone, Value: "example.com", Direction: dnsroute.DirectionBypass},
	}, dnsroute.DirectionTunnel)}

	direction, matched := policy.ForName("files.example.com")
	if !matched || direction != dnsroute.DirectionBypass {
		t.Errorf("the name went %q (matched %v), want past the tunnel", direction, matched)
	}
	if _, matched = policy.ForName("example.org"); matched {
		t.Error("a name nobody named was reported as matched")
	}
}

func TestTheIndexDecidesAsTheListsDo(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	prefixAt := func() netip.Prefix {
		if random.IntN(4) == 0 {
			var raw [16]byte
			raw[0], raw[1] = 0x20, 0x01
			raw[2] = byte(random.IntN(4))
			return netip.PrefixFrom(netip.AddrFrom16(raw), 16+random.IntN(113)).Masked()
		}
		raw := [4]byte{byte(random.IntN(4)), byte(random.IntN(256)), byte(random.IntN(256)), byte(random.IntN(256))}
		return netip.PrefixFrom(netip.AddrFrom4(raw), random.IntN(33)).Masked()
	}
	some := func(count int) []netip.Prefix {
		list := make([]netip.Prefix, count)
		for index := range list {
			list[index] = prefixAt()
		}
		return list
	}
	linear := Policy{
		Names:   dnsroute.Rules{Default: dnsroute.DirectionTunnel},
		Tunnel:  some(300),
		Bypass:  some(300),
		Refused: some(20),
	}
	indexed := linear.Indexed()

	for range 20000 {
		target := prefixAt().Addr()
		want, wantMatched := linear.Decide(target)
		got, gotMatched := indexed.Decide(target)
		if got != want || gotMatched != wantMatched {
			t.Fatalf("%v: indexed %v %v, lists %v %v", target, got, gotMatched, want, wantMatched)
		}
	}
}

// A held rule about the name decides before any address, and a plain one about
// the name leaves the address's held rules out, as names come first here.
func TestAHeldRefusalTakesTheFlowsItHolds(t *testing.T) {
	quic := flowcond.Condition{Protocol: flowcond.UDP, Ports: "443"}
	policy := Policy{
		Names: dnsroute.NameRules([]dnsroute.Rule{
			{Kind: dnsroute.KindZone, Value: "youtube.com", Direction: dnsroute.DirectionBlock, When: quic},
			{Kind: dnsroute.KindZone, Value: "example.com", Direction: dnsroute.DirectionTunnel},
		}, dnsroute.DirectionTunnel),
		Held: []flowcond.Refusal{{Prefix: netip.MustParsePrefix("203.0.113.0/24"), When: quic}},
	}
	held := address(t, "203.0.113.7")
	for _, indexed := range []Policy{policy, policy.Indexed()} {
		for _, test := range []struct {
			about    string
			name     string
			address  netip.Addr
			protocol uint8
			port     uint16
			want     bool
		}{
			{"a held name", "www.youtube.com", netip.Addr{}, flowcond.UDP, 443, true},
			{"a held name on another port", "www.youtube.com", netip.Addr{}, flowcond.UDP, 80, false},
			{"a held address", "", held, flowcond.UDP, 443, true},
			{"a held address over TCP", "", held, flowcond.TCP, 443, false},
			{"a held address of a name no rule names", "cdn.org", held, flowcond.UDP, 443, true},
			{"a held address of a name a plain rule decides", "www.example.com", held, flowcond.UDP, 443, false},
			{"an address nobody holds", "", address(t, "198.51.100.7"), flowcond.UDP, 443, false},
		} {
			if got := indexed.RefusesFlow(test.name, test.address, test.protocol, test.port); got != test.want {
				t.Errorf("%s: refused %t, want %t", test.about, got, test.want)
			}
		}
	}
	if direction := policy.ForAddress(held); direction != dnsroute.DirectionTunnel {
		t.Errorf("the address goes %s without a flow, want the default", direction)
	}
}
