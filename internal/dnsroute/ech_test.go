package dnsroute

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"verqis.local/netkit/ech"
)

// echConfigs is an ECHConfigList of one draft-13 configuration fronting as
// [front]: what an HTTPS record of a Cloudflare name carries.
func echConfigs(front string) []byte {
	contents := []byte{0x2a, 0x00, 0x20}                   // config id, KEM
	contents = binary.BigEndian.AppendUint16(contents, 32) // public key
	contents = append(contents, make([]byte, 32)...)
	contents = binary.BigEndian.AppendUint16(contents, 4) // one cipher suite
	contents = append(contents, 0x00, 0x01, 0x00, 0x01)
	contents = append(contents, 0x00, byte(len(front))) // maximum name length
	contents = append(contents, front...)
	contents = append(contents, 0x00, 0x00) // no extensions

	config := binary.BigEndian.AppendUint16(nil, 0xfe0d)
	config = binary.BigEndian.AppendUint16(config, uint16(len(contents)))
	config = append(config, contents...)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(config))), config...)
}

func httpsResponse(values ...dns.SVCBKeyValue) *dns.Msg {
	response := new(dns.Msg)
	response.SetQuestion("example.ru.", dns.TypeHTTPS)
	response.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
		Hdr:      dns.RR_Header{Name: "example.ru.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
		Priority: 1,
		Target:   ".",
		Value:    values,
	}}}
	return response
}

func pastTheTunnel([]netip.Addr) bool { return true }

func keysOf(response *dns.Msg) []dns.SVCBKey {
	var keys []dns.SVCBKey
	for _, pair := range response.Answer[0].(*dns.HTTPS).Value {
		keys = append(keys, pair.Key())
	}
	return keys
}

// A browser told about Cloudflare's ECH writes a hello the box drops, told nothing it writes
// the name in the open. The rest of the record is what it still needs to connect.
func TestABlockedECHIsTakenOutOfAnAnswer(t *testing.T) {
	response := httpsResponse(
		&dns.SVCBAlpn{Alpn: []string{"h2"}},
		&dns.SVCBECHConfig{ECH: echConfigs("cloudflare-ech.com")},
	)

	if !withoutBlockedECH(response, pastTheTunnel) {
		t.Fatal("nothing was taken")
	}
	if keys := keysOf(response); len(keys) != 1 || keys[0] != dns.SVCB_ALPN {
		t.Errorf("keys = %v, want alpn alone", keys)
	}
	if _, err := response.Pack(); err != nil {
		t.Errorf("the answer no longer packs: %v", err)
	}
}

// The block keys on Cloudflare's outer name. An ECH fronted by another passes,
// and taking it out would give up privacy the network leaves alone.
func TestAnECHFrontedByAnotherNameIsKept(t *testing.T) {
	response := httpsResponse(&dns.SVCBECHConfig{ECH: echConfigs("ech.example.net")})

	if withoutBlockedECH(response, pastTheTunnel) {
		t.Error("an ECH the network does not block was taken out")
	}
}

// joined is one ECHConfigList of the configurations of [lists].
func joined(lists ...[]byte) []byte {
	var configs []byte
	for _, list := range lists {
		configs = append(configs, list[2:]...)
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(configs))), configs...)
}

// Of a list that also carries another front, only Cloudflare's configuration
// goes: the other still keeps the name private, and the network passes it.
func TestOnlyTheBlockedConfigurationOfAMixedListIsTakenOut(t *testing.T) {
	other := echConfigs("ech.example.net")
	response := httpsResponse(
		&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_ECHCONFIG}},
		&dns.SVCBECHConfig{ECH: joined(echConfigs("cloudflare-ech.com"), other)},
	)

	if !withoutBlockedECH(response, pastTheTunnel) {
		t.Fatal("nothing was taken")
	}
	values := response.Answer[0].(*dns.HTTPS).Value
	if len(values) != 2 {
		t.Fatalf("values = %v, want mandatory and the other configuration", values)
	}
	if config, ok := values[1].(*dns.SVCBECHConfig); !ok || !bytes.Equal(config.ECH, other) {
		t.Errorf("the configuration left is %v, want the other one", values[1])
	}
	if mandatory, ok := values[0].(*dns.SVCBMandatory); !ok || len(mandatory.Code) != 1 {
		t.Errorf("mandatory = %v, want it still naming the key that stayed", values[0])
	}
}

// Flows that go through the tunnel never meet the box, and their ECH keeps the
// name private. The decision is given the addresses the record hints at.
func TestABlockedECHOfFlowsInsideTheTunnelIsKept(t *testing.T) {
	response := httpsResponse(
		&dns.SVCBECHConfig{ECH: echConfigs("cloudflare-ech.com")},
		&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("198.51.100.7")}},
	)
	var asked []netip.Addr

	taken := withoutBlockedECH(response, func(hints []netip.Addr) bool {
		asked = hints
		return false
	})

	if taken || len(keysOf(response)) != 2 {
		t.Errorf("the ECH of a tunnelled flow was taken out, keys = %v", keysOf(response))
	}
	if len(asked) != 1 || asked[0] != netip.MustParseAddr("198.51.100.7") {
		t.Errorf("the decision was given %v, want the hinted address", asked)
	}
}

func signatureOver(covered uint16, keyTag uint16) *dns.RRSIG {
	return &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: "example.ru.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
		TypeCovered: covered,
		Algorithm:   dns.ECDSAP256SHA256,
		Labels:      2,
		OrigTtl:     300,
		Expiration:  2_000_000_000,
		Inception:   1_000_000_000,
		KeyTag:      keyTag,
		SignerName:  "ru.",
		Signature:   "aGVsbG8=",
	}
}

// A changed record no longer matches its signature: the answer must stop
// claiming authenticity, and the signature it broke goes with it, while one over
// another type stays.
func TestTakingECHOutDropsTheAuthenticityItBroke(t *testing.T) {
	response := httpsResponse(
		&dns.SVCBAlpn{Alpn: []string{"h2"}},
		&dns.SVCBECHConfig{ECH: echConfigs("cloudflare-ech.com")},
	)
	response.AuthenticatedData = true
	response.Answer = append(response.Answer,
		signatureOver(dns.TypeHTTPS, 12345),
		signatureOver(dns.TypeA, 54321),
	)

	if !withoutBlockedECH(response, pastTheTunnel) {
		t.Fatal("nothing was taken")
	}
	if response.AuthenticatedData {
		t.Error("the answer still claims authenticity after it was changed")
	}

	covered := map[uint16]bool{}
	for _, record := range response.Answer {
		if signature, ok := record.(*dns.RRSIG); ok {
			covered[signature.TypeCovered] = true
		}
	}
	if covered[dns.TypeHTTPS] {
		t.Error("the signature over the rewritten HTTPS record was kept")
	}
	if !covered[dns.TypeA] {
		t.Error("a signature over another type was dropped")
	}
	if _, err := response.Pack(); err != nil {
		t.Errorf("the answer no longer packs: %v", err)
	}
}

// An answer nothing changed keeps its AD flag and its signatures.
func TestAnUntouchedAnswerKeepsItsAuthenticity(t *testing.T) {
	response := httpsResponse(&dns.SVCBECHConfig{ECH: echConfigs("ech.example.net")})
	response.AuthenticatedData = true
	response.Answer = append(response.Answer, signatureOver(dns.TypeHTTPS, 12345))

	if withoutBlockedECH(response, pastTheTunnel) {
		t.Fatal("an ECH the network does not block was taken out")
	}
	if !response.AuthenticatedData {
		t.Error("the AD flag was cleared on an answer nothing changed")
	}
	if len(response.Answer) != 2 {
		t.Errorf("an answer that was not modified lost records: %d left", len(response.Answer))
	}
}

// A client ignores a record whose `mandatory` names a key it does not carry.
func TestMandatoryStopsNamingTheTakenKey(t *testing.T) {
	response := httpsResponse(
		&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_ALPN, dns.SVCB_ECHCONFIG}},
		&dns.SVCBAlpn{Alpn: []string{"h2"}},
		&dns.SVCBECHConfig{ECH: echConfigs("cloudflare-ech.com")},
	)

	withoutBlockedECH(response, pastTheTunnel)
	mandatory, ok := response.Answer[0].(*dns.HTTPS).Value[0].(*dns.SVCBMandatory)
	if !ok {
		t.Fatalf("keys = %v, want mandatory first", keysOf(response))
	}
	if len(mandatory.Code) != 1 || mandatory.Code[0] != dns.SVCB_ALPN {
		t.Errorf("mandatory = %v, want alpn alone", mandatory.Code)
	}
}

func TestAStubValidatingItselfGetsTheSignedAnswer(t *testing.T) {
	request := new(dns.Msg)
	request.SetQuestion("example.ru.", dns.TypeHTTPS)
	if !exposesECH(request) {
		t.Fatal("an HTTPS question is not looked at")
	}
	request.SetEdns0(dns.DefaultMsgSize, true)
	if !exposesECH(request) {
		t.Error("a stub asking for signatures alone is passed by")
	}
	request.CheckingDisabled = true
	if exposesECH(request) {
		t.Error("an answer a validating stub checks itself would be rewritten")
	}
}

func FuzzWithoutBlockedECH(f *testing.F) {
	for _, response := range []*dns.Msg{
		httpsResponse(&dns.SVCBECHConfig{ECH: echConfigs(blockedECHFront)}),
		httpsResponse(
			&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_ECHCONFIG}},
			&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("198.51.100.7")}},
			&dns.SVCBECHConfig{ECH: joined(echConfigs(blockedECHFront), echConfigs("example.com"))},
		),
	} {
		wire, err := response.Pack()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(wire)
	}
	f.Fuzz(func(t *testing.T, wire []byte) {
		response := new(dns.Msg)
		if err := response.Unpack(wire); err != nil {
			return
		}
		if !withoutBlockedECH(response, pastTheTunnel) {
			return
		}
		if response.AuthenticatedData {
			t.Errorf("a rewritten answer still claims AD")
		}
		for _, section := range [][]dns.RR{response.Answer, response.Extra} {
			for _, record := range section {
				https, ok := record.(*dns.HTTPS)
				if !ok {
					continue
				}
				for _, pair := range https.Value {
					if config, ok := pair.(*dns.SVCBECHConfig); ok && ech.FrontsAs(config.ECH, blockedECHFront) {
						t.Errorf("an ECH under %s is left", blockedECHFront)
					}
				}
			}
		}
		if _, err := response.Pack(); err != nil {
			t.Fatalf("the rewritten answer does not pack: %v", err)
		}
	})
}
