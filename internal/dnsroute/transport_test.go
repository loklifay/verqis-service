package dnsroute

import "testing"

func TestTheTransportDecidesThePort(t *testing.T) {
	cases := map[Transport]string{
		TransportPlain: "1.1.1.1:53",
		TransportTLS:   "1.1.1.1:853",
		TransportHTTPS: "1.1.1.1:443",
		TransportQUIC:  "1.1.1.1:853",
	}
	for transport, want := range cases {
		endpoints, err := endpointsFor([]string{"1.1.1.1"}, transport)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", transport, err)
		}
		if len(endpoints) != 1 || endpoints[0].address != want {
			t.Errorf("%s went to %+v, want %s", transport, endpoints, want)
		}
	}
}

func TestAnAddressOfTheSecondFamilyIsBracketed(t *testing.T) {
	endpoints, err := endpointsFor([]string{"2606:4700:4700::1111"}, TransportHTTPS)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := endpoints[0].address; got != "[2606:4700:4700::1111]:443" {
		t.Errorf("went to %s, want the address in brackets", got)
	}
}

func TestAnEncryptedTransportRefusesANameForAResolver(t *testing.T) {
	if _, err := endpointsFor([]string{"dns.example"}, TransportTLS); err == nil {
		t.Fatal("a name was accepted as the address of an encrypted resolver")
	}
	// In the open a name is accepted: the machine's stub resolves it.
	if _, err := endpointsFor([]string{"dns.example"}, TransportPlain); err != nil {
		t.Fatalf("the open transport refused a name: %v", err)
	}
}

func TestATransportNobodyKnowsIsRefused(t *testing.T) {
	if _, err := endpointsFor([]string{"1.1.1.1"}, Transport("carrier-pigeon")); err == nil {
		t.Fatal("an unknown transport was accepted")
	}
}

func TestParsingATransport(t *testing.T) {
	for _, word := range []string{"", "plain", "tls", "https", "quic"} {
		if _, err := ParseTransport(word); err != nil {
			t.Errorf("%q was refused: %v", word, err)
		}
	}
	transport, err := ParseTransport("carrier-pigeon")
	if err == nil {
		t.Fatal("an unknown word was accepted")
	}
	if !transport.Encrypted() {
		t.Error("an unknown word came back as the open transport")
	}
	if plain, _ := ParseTransport(""); plain.Encrypted() {
		t.Error("an absent word came back as encrypted")
	}
}
