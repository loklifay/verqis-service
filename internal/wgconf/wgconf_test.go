package wgconf

import (
	"strings"
	"testing"
)

const amneziaDocument = `[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.8.1.2/32, fd00::2/128
DNS = 1.1.1.1
MTU = 1280
Jc = 4
Jmin = 10
Jmax = 50
S1 = 86
S2 = 74
H1 = 1061159838
H2 = 1474896234
H3 = 2135294153
H4 = 1281340829
I1 = <b 0x5245474953544552>

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
PresharedKey = TPJkHapEnLSUZ7TtfMaw+wq7XH8axAoAsOTjhTz9e/w=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.7:51820
PersistentKeepalive = 25
`

func TestAnAmneziaDocumentParses(t *testing.T) {
	config, err := FromWgQuick(amneziaDocument, "Verqis")
	if err != nil {
		t.Fatalf("the document did not parse: %v", err)
	}
	if got := len(config.Interface.Addresses); got != 2 {
		t.Errorf("%d addresses, want 2", got)
	}
	if config.Interface.MTU != 1280 {
		t.Errorf("MTU %d, want 1280", config.Interface.MTU)
	}
	if config.Interface.JunkPacketCount != 4 {
		t.Errorf("Jc %d, want 4", config.Interface.JunkPacketCount)
	}
	if len(config.Peers) != 1 || config.Peers[0].Endpoint.Port != 51820 {
		t.Fatalf("the peer is %+v", config.Peers)
	}
}

func TestTheEngineHearsTheObfuscationAndThePeer(t *testing.T) {
	config, err := FromWgQuick(amneziaDocument, "Verqis")
	if err != nil {
		t.Fatal(err)
	}
	uapi, err := config.ToUAPI()
	if err != nil {
		t.Fatalf("no UAPI: %v", err)
	}
	for _, line := range []string{
		"jc=4", "jmin=10", "jmax=50", "s1=86", "s2=74", "h1=1061159838",
		"i1=<b 0x5245474953544552>",
		"endpoint=198.51.100.7:51820", "persistent_keepalive_interval=25",
		"allowed_ip=0.0.0.0/0", "allowed_ip=::/0",
	} {
		if !strings.Contains(uapi, line+"\n") {
			t.Errorf("the UAPI lacks %q:\n%s", line, uapi)
		}
	}
}

func TestAnIPv6EndpointReachesTheEngineInBrackets(t *testing.T) {
	for endpoint, want := range map[string]string{
		"[2001:db8::7]:51820":         "endpoint=[2001:db8::7]:51820",
		"[::ffff:198.51.100.7]:51820": "endpoint=[::ffff:198.51.100.7]:51820",
	} {
		document := strings.Replace(amneziaDocument, "198.51.100.7:51820", endpoint, 1)
		config, err := FromWgQuick(document, "Verqis")
		if err != nil {
			t.Fatalf("%s did not parse: %v", endpoint, err)
		}
		uapi, err := config.ToUAPI()
		if err != nil {
			t.Fatalf("no UAPI for %s: %v", endpoint, err)
		}
		if !strings.Contains(uapi, want+"\n") {
			t.Errorf("the UAPI lacks %q:\n%s", want, uapi)
		}
	}
}

func TestAMissingKeyIsRefused(t *testing.T) {
	broken := strings.Replace(amneziaDocument, "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n", "", 1)
	if _, err := FromWgQuick(broken, "Verqis"); err == nil {
		t.Error("a document without a private key parsed")
	}
}

func TestTheBoundsOfTheNumbersADocumentCarries(t *testing.T) {
	for name, test := range map[string]struct {
		line    string
		replace string
		valid   bool
	}{
		"the lowest MTU":          {"MTU = 1280", "MTU = 576", true},
		"an MTU below it":         {"MTU = 1280", "MTU = 575", false},
		"the highest MTU":         {"MTU = 1280", "MTU = 65535", true},
		"an MTU above it":         {"MTU = 1280", "MTU = 65536", false},
		"the highest listen port": {"MTU = 1280", "MTU = 1280\nListenPort = 65535", true},
		"a listen port above it":  {"MTU = 1280", "MTU = 1280\nListenPort = 65536", false},
		"a negative listen port":  {"MTU = 1280", "MTU = 1280\nListenPort = -1", false},
		"the highest junk count":  {"Jc = 4", "Jc = 65535", true},
		"a junk count above it":   {"Jc = 4", "Jc = 65536", false},
		"a negative junk count":   {"Jc = 4", "Jc = -1", false},
		"the highest endpoint":    {"Endpoint = 198.51.100.7:51820", "Endpoint = 198.51.100.7:65535", true},
		"an endpoint port above":  {"Endpoint = 198.51.100.7:51820", "Endpoint = 198.51.100.7:65536", false},
		"an endpoint without one": {"Endpoint = 198.51.100.7:51820", "Endpoint = 198.51.100.7", false},
		"an IPv4 prefix to 32":    {"Address = 10.8.1.2/32, fd00::2/128", "Address = 10.8.1.2/32", true},
		"an IPv4 prefix past 32":  {"Address = 10.8.1.2/32, fd00::2/128", "Address = 10.8.1.2/33", false},
		"an IPv6 prefix to 128":   {"Address = 10.8.1.2/32, fd00::2/128", "Address = fd00::2/128", true},
		"an IPv6 prefix past 128": {"Address = 10.8.1.2/32, fd00::2/128", "Address = fd00::2/129", false},
	} {
		document := strings.Replace(amneziaDocument, test.line, test.replace, 1)
		if document == amneziaDocument {
			t.Fatalf("%s: the document has no %q to change", name, test.line)
		}
		if _, err := FromWgQuick(document, "Verqis"); (err == nil) != test.valid {
			t.Errorf("%s: parsed with %v, want valid %t", name, err, test.valid)
		}
	}
}

func TestOnlyOffAutoMainOrANumberIsATable(t *testing.T) {
	for table, want := range map[string]struct{ valid, off bool }{
		"off":     {true, true},
		"auto":    {true, false},
		"main":    {true, false},
		"51820":   {true, false},
		"nothing": {false, false},
	} {
		document := strings.Replace(amneziaDocument, "MTU = 1280", "MTU = 1280\nTable = "+table, 1)

		config, err := FromWgQuick(document, "Verqis")

		if (err == nil) != want.valid {
			t.Errorf("Table = %s: parsed with %v, want valid %t", table, err, want.valid)
			continue
		}
		if err == nil && config.Interface.TableOff != want.off {
			t.Errorf("Table = %s: off is %t, want %t", table, config.Interface.TableOff, want.off)
		}
	}
}

func TestAKeepaliveThatIsOffReachesTheEngineAsZero(t *testing.T) {
	document := strings.Replace(amneziaDocument, "PersistentKeepalive = 25", "PersistentKeepalive = off", 1)
	config, err := FromWgQuick(document, "Verqis")
	if err != nil {
		t.Fatalf("the document did not parse: %v", err)
	}

	if got := config.Peers[0].PersistentKeepalive; got != "0" {
		t.Errorf("keepalive = %q, want 0", got)
	}
}

func TestAnAddressKeepsItsFamilyAndMasksItselfToItsPrefix(t *testing.T) {
	for text, want := range map[string]struct {
		bits   uint8
		masked string
	}{
		"10.8.1.2/24":    {32, "10.8.1.0/24"},
		"10.8.1.2":       {32, "10.8.1.2/32"},
		"fd00:1:2::7/48": {128, "fd00:1:2::/48"},
		"fd00::7":        {128, "fd00::7/128"},
	} {
		address, err := parseIPCidr(text)
		if err != nil {
			t.Fatalf("%s did not parse: %v", text, err)
		}
		if address.Bits() != want.bits {
			t.Errorf("%s has %d bits, want %d", text, address.Bits(), want.bits)
		}
		address.MaskSelf()
		if got := address.String(); got != want.masked {
			t.Errorf("%s masks to %s, want %s", text, got, want.masked)
		}
	}
}

func TestADNSNameThatIsNoAddressIsASearchDomain(t *testing.T) {
	document := strings.Replace(amneziaDocument, "DNS = 1.1.1.1", "DNS = 1.1.1.1, corp.example", 1)

	config, err := FromWgQuick(document, "Verqis")
	if err != nil {
		t.Fatalf("the document did not parse: %v", err)
	}

	if len(config.Interface.DNS) != 1 || config.Interface.DNS[0].String() != "1.1.1.1" {
		t.Errorf("resolvers = %v, want 1.1.1.1", config.Interface.DNS)
	}
	if len(config.Interface.DNSSearch) != 1 || config.Interface.DNSSearch[0] != "corp.example" {
		t.Errorf("search domains = %v, want corp.example", config.Interface.DNSSearch)
	}
}
