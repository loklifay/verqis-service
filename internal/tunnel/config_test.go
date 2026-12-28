package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
	"verqis-service/internal/clienttest"

	"verqis.local/wgextras"
)

const (
	clientPrivateKey = "gYh65aoeHjOPUQbLAZQnnJgHnd2ljBDuJNjekrDUn5Y="
	serverPublicKey  = "MPp5aDTY9YkMw3qsx/V7pgV034uLTiFEMDZcuVoTeUM="
	presharedKey     = "+VaRi4e0WKx37YO6imUxoQupdk81h/2cjJCsR8+fLks="
	protectionKey    = "Sy9cqeHgWidhvREaNdkSshcEGbqr3AOyfdqBBaDDNr8="
)

// The object the tunnel channel sends, exactly as the Android side receives it.
func awgClientJSON(overrides ...string) string {
	document := `{
	  "protocol": "awg",
	  "description": "Test server",
	  "hostName": "203.0.113.10",
	  "dns1": "1.1.1.1",
	  "dns2": "1.0.0.1",
	  "config_version": 0,
	  "awg_config_data": {
	    "isObfuscationEnabled": true,
	    "hostName": "203.0.113.10",
	    "port": 55424,
	    "client_ip": "10.8.1.2",
	    "client_priv_key": "` + clientPrivateKey + `",
	    "server_pub_key": "` + serverPublicKey + `",
	    "psk_key": "` + presharedKey + `",
	    "allowed_ips": ["0.0.0.0/0", "::/0"],
	    "mtu": "1376",
	    "persistent_keep_alive": "25-35",
	    "Jc": "4", "Jmin": "40", "Jmax": "70",
	    "S1": "15", "S2": "16", "S3": "17", "S4": "12",
	    "H1": "1", "H2": "2", "H3": "3", "H4": "4",
	    "I1": "<b 0xf1>", "I2": "", "I3": "", "I4": "", "I5": "",
	    "HeaderProtectionKey": "` + protectionKey + `",
	    "ContentPaddingAddition": "10-100",
	    "RekeyAfterTime": "100-120",
	    "RekeyTimeout": "3-7",
	    "RejectAfterTime": "150-180",
	    "KeepaliveTimeout": "5-15",
	    "MaxHandshakeAttempts": "15-20",
	    "RandomTrailers": "on",
	    "DisableCookies": "on"
	  }
	}`
	for index := 0; index+1 < len(overrides); index += 2 {
		document = strings.Replace(document, overrides[index], overrides[index+1], 1)
	}
	return document
}

func TestHopPlanFromReadsTheBandAndTheCadence(t *testing.T) {
	document := awgClientJSON(
		`"config_version": 0,`,
		`"config_version": 0,
	  "portHopping": {
	    "from": 20000, "to": 20099,
	    "minPeriod": 25, "maxPeriod": 70, "settleFor": 10
	  },`,
	)

	plan := HopPlanFrom([]byte(document))
	if !plan.Valid() {
		t.Fatalf("plan = %+v, want a usable one", plan)
	}
	if plan.From != 20000 || plan.To != 20099 {
		t.Errorf("band = %d-%d, want 20000-20099", plan.From, plan.To)
	}
	if plan.MinPeriod != 25*time.Second || plan.MaxPeriod != 70*time.Second {
		t.Errorf("cadence = %v-%v, want 25s-70s", plan.MinPeriod, plan.MaxPeriod)
	}
	if plan.SettleFor != 10*time.Second {
		t.Errorf("window = %v, want 10s", plan.SettleFor)
	}
}

func TestHopPlanFromIsEmptyWithoutABand(t *testing.T) {
	if plan := HopPlanFrom([]byte(awgClientJSON())); plan.Valid() {
		t.Errorf("plan = %+v, want none", plan)
	}
}

func TestHopPlanFromRefusesWhatItCannotRead(t *testing.T) {
	for name, block := range map[string]string{
		"no upper end":     `{"from": 20000, "minPeriod": 25, "maxPeriod": 70, "settleFor": 10}`,
		"a band of one":    `{"from": 20000, "to": 20000, "minPeriod": 25, "maxPeriod": 70, "settleFor": 10}`,
		"no cadence":       `{"from": 20000, "to": 20099}`,
		"cadence reversed": `{"from": 20000, "to": 20099, "minPeriod": 70, "maxPeriod": 25, "settleFor": 10}`,
		"window too long":  `{"from": 20000, "to": 20099, "minPeriod": 25, "maxPeriod": 70, "settleFor": 40}`,
		"not an object":    `"20000-20099"`,
	} {
		document := awgClientJSON(
			`"config_version": 0,`,
			`"config_version": 0, "portHopping": `+block+`,`,
		)
		if plan := HopPlanFrom([]byte(document)); plan.Valid() {
			t.Errorf("%s: plan = %+v, want none", name, plan)
		}
	}
}

func TestASessionNamedByItsAddressSaysSo(t *testing.T) {
	for document, want := range map[string]bool{
		`{"protocol": "xray", "description": "Home", "hostName": "vpn.example"}`:        false,
		`{"protocol": "xray", "description": "VPN.example", "hostName": "vpn.example"}`: true,
		`{"protocol": "xray", "description": "203.0.113.10"}`:                           true,
		`{"protocol": "awg", "description": "edge.example",
			"awg_config_data": {"hostName": "edge.example"}}`: true,
		`{"protocol": "xray", "hostName": "vpn.example"}`: false,
	} {
		if got := sessionIdentityOf([]byte(document)).NameIsAddress; got != want {
			t.Errorf("%s: name is address = %v, want %v", document, got, want)
		}
	}
}

// A session the service raises again after its restart is read from the stored
// config, so the digest outlives the client that wrote it.
func TestASessionCarriesTheDigestItWasRaisedWith(t *testing.T) {
	raised := sessionIdentityOf([]byte(`{"protocol": "awg", "sessionServerId": "a3f1c2",
		"sessionConfigDigest": "5f1d0c3e"}`))
	if raised.ConfigDigest != "5f1d0c3e" {
		t.Errorf("digest = %q, want the one in the config", raised.ConfigDigest)
	}
	if byHand := sessionIdentityOf([]byte(`{"protocol": "awg"}`)); byHand.ConfigDigest != "" {
		t.Errorf("digest = %q for a config raised by hand", byHand.ConfigDigest)
	}
}

func TestASessionReadsItsSecondFamilyAsTheClientDoes(t *testing.T) {
	half := func(protocol, allowed, address string) string {
		return `{"protocol": "` + protocol + `", "` + protocol + `_config_data": {"allowed_ips": ` +
			allowed + `, "client_ip": "` + address + `"}}`
	}
	for document, want := range map[string]string{
		half("awg", `["0.0.0.0/0"]`, "10.8.1.2/32"):                                      "bypass",
		half("awg", `["0.0.0.0/0", "::/0"]`, "10.8.1.2/32"):                              "block",
		half("awg", `["0.0.0.0/0", "::/0"]`, "10.8.1.2/32, fd12:3456:789a::a08:102/128"): "tunnel",
		half("wireguard", `["0.0.0.0/0", "::/0"]`, "fd12:3456:789a::a08:102/128"):        "tunnel",
		half("awg", `["10.0.0.0/8"]`, "10.8.1.2/32"):                                     "bypass",
		half("awg", `[]`, "10.8.1.2/32"):                                                 "",
		`{"protocol": "xray"}`:                                                           "block",
		`{"protocol": "xray", "ipv6Mode": "tunnel"}`:                                     "tunnel",
		`{"protocol": "ssxray", "ipv6Mode": "bypass"}`:                                   "bypass",
		`{"protocol": "xray", "ipv6Mode": "tunnel", "proxy": {"port": 1080}}`:            "",
	} {
		if got := sessionIdentityOf([]byte(document)).IPv6; got != want {
			t.Errorf("%s: ipv6 = %q, want %q", document, got, want)
		}
	}
}

func TestASessionNamesTheResolverPlanItRunsOn(t *testing.T) {
	for document, want := range map[string]SessionResolver{
		`{"protocol": "awg", "dns1": "1.1.1.1", "dns2": "8.8.8.8"}`:                           {Address: "1.1.1.1", Transport: "plain"},
		`{"protocol": "wireguard", "dns1": "1.1.1.1", "dnsTransport": "tls"}`:                 {Address: "1.1.1.1", Transport: "tls"},
		`{"protocol": "awg", "dns1": "1.1.1.1", "dnsTransport": "doq"}`:                       {Address: "1.1.1.1", Transport: "doq"},
		`{"protocol": "awg", "dns1": "1.1.1.1", "dnsTransport": "https", "systemDns": true}`:  {Transport: "plain", SystemDNS: true},
		`{"protocol": "awg", "dns1": "1.1.1.1", "systemDns": true, "proxy": {"port": 1080}}`:  {Address: "1.1.1.1", Transport: "plain"},
		`{"protocol": "xray", "dns1": "9.9.9.9", "dnsTransport": "https", "systemDns": true}`: {Address: "9.9.9.9", Transport: "https"},
		`{"description": "Home"}`: {},
	} {
		if got := sessionIdentityOf([]byte(document)).Resolver; got != want {
			t.Errorf("%s: resolver = %+v, want %+v", document, got, want)
		}
	}
}

// The address a probe found answering is dialled by the start it came with
// alone. The session keeps the name, which a later raise looks up again.
func TestTheAnsweringAddressIsDialledOnceAndTheNameKept(t *testing.T) {
	named := awgClientJSON(
		`"203.0.113.10"`, `"vpn.example"`,
		`"203.0.113.10"`, `"vpn.example"`,
		`"config_version": 0,`, `"config_version": 0, "answeringAddress": "198.51.100.8",`,
	)

	first, err := FromClientJSON([]byte(named))
	if err != nil {
		t.Fatalf("the start would not read: %v", err)
	}
	if host := first.Peers[0].Endpoint.Host; host != "198.51.100.8" {
		t.Errorf("the start dials %q, want the address that answered", host)
	}

	kept := withoutAnsweringAddress([]byte(named))
	again, err := FromClientJSON(kept)
	if err != nil {
		t.Fatalf("the kept session would not read: %v", err)
	}
	host := again.Peers[0].Endpoint.Host
	if host != "vpn.example" {
		t.Fatalf("the kept session names %q, want the name", host)
	}
	address, err := serverAddress(context.Background(), host, nil, answering("203.0.113.9"))
	if err != nil || address != "203.0.113.9" {
		t.Errorf("a raise again dials %q, %v; want what the name resolves to now", address, err)
	}
}

func TestAConfigWithoutAnAnsweringAddressIsKeptAsSent(t *testing.T) {
	raw := []byte(awgClientJSON())

	if kept := withoutAnsweringAddress(raw); !bytes.Equal(kept, raw) {
		t.Errorf("the config became %s", kept)
	}
}

func TestWgQuickCarriesEveryField(t *testing.T) {
	document, err := WgQuickFromClientJSON([]byte(awgClientJSON()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, line := range []string{
		"PrivateKey = " + clientPrivateKey,
		"Address = 10.8.1.2",
		"MTU = 1376",
		"DNS = 1.1.1.1, 1.0.0.1",
		"Jc = 4",
		"Jmin = 40",
		"H4 = 4",
		"I1 = <b 0xf1>",
		"HeaderProtectionKey = " + protectionKey,
		"RandomTrailers = on",
		"PublicKey = " + serverPublicKey,
		"PresharedKey = " + presharedKey,
		"AllowedIPs = 0.0.0.0/0, ::/0",
		"Endpoint = 203.0.113.10:55424",
		"PersistentKeepalive = 25-35",
	} {
		if !strings.Contains(document, line) {
			t.Errorf("missing %q in\n%s", line, document)
		}
	}

	// Empty values must not appear: the parser rejects a key with nothing after it.
	if strings.Contains(document, "I2 =") {
		t.Errorf("an empty value was written:\n%s", document)
	}
}

func TestConfigParsesWithEveryObfuscationParameter(t *testing.T) {
	config, err := FromClientJSON([]byte(awgClientJSON()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if config.Name != Name {
		t.Errorf("tunnel name = %q, want %q", config.Name, Name)
	}
	if got := config.Interface.JunkPacketCount; got != 4 {
		t.Errorf("Jc = %d, want 4", got)
	}
	if got := config.Interface.TransportPacketMagicHeader; got != "4" {
		t.Errorf("H4 = %q, want 4", got)
	}
	if got := config.Interface.IPackets["i1"]; got != "<b 0xf1>" {
		t.Errorf("I1 = %q", got)
	}
	if config.Interface.HeaderProtectionKey.IsZero() {
		t.Error("HeaderProtectionKey was dropped")
	}
	if got := config.Interface.RandomTrailers; got != "on" {
		t.Errorf("RandomTrailers = %q, want on", got)
	}
	if len(config.Peers) != 1 {
		t.Fatalf("peers = %d, want 1", len(config.Peers))
	}
	if got := config.Peers[0].PersistentKeepalive; got != "25-35" {
		t.Errorf("PersistentKeepalive = %q, want the range as written", got)
	}
	if got := config.Peers[0].Endpoint.Port; got != 55424 {
		t.Errorf("port = %d, want 55424", got)
	}
	if len(config.Interface.DNS) != 2 {
		t.Errorf("DNS servers = %d, want 2", len(config.Interface.DNS))
	}
}

func TestWireGuardConfigCarriesNoObfuscation(t *testing.T) {
	document := `{
	  "protocol": "wireguard",
	  "hostName": "203.0.113.10",
	  "wireguard_config_data": {
	    "hostName": "203.0.113.10",
	    "port": "51820",
	    "client_ip": "10.8.1.2",
	    "client_priv_key": "` + clientPrivateKey + `",
	    "server_pub_key": "` + serverPublicKey + `",
	    "allowed_ips": ["0.0.0.0/0"],
	    "persistent_keep_alive": "25",
	    "Jc": "4"
	  }
	}`
	produced, err := WgQuickFromClientJSON([]byte(document))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(produced, "Jc") {
		t.Errorf("an obfuscation parameter reached a WireGuard config:\n%s", produced)
	}
	if !strings.Contains(produced, "Endpoint = 203.0.113.10:51820") {
		t.Errorf("port given as a string was lost:\n%s", produced)
	}
	if _, err = FromClientJSON([]byte(document)); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestAConfigThatNamesNoAllowedAddressesIsRefused(t *testing.T) {
	for _, written := range []string{
		"",
		`"allowed_ips": [],`,
		`"allowed_ips": ["", "  "],`,
	} {
		document := awgClientJSON(`"allowed_ips": ["0.0.0.0/0", "::/0"],`, written)
		if _, err := WgQuickFromClientJSON([]byte(document)); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("allowed_ips as %q gave %v, want ErrInvalidConfig", written, err)
		}
	}
}

// No MTU line is what arms amneziawg-windows's own MTU monitor, which follows the
// default route.
func TestConfigWithoutMtuWritesNoMtuLine(t *testing.T) {
	document, err := WgQuickFromClientJSON([]byte(awgClientJSON(
		`"mtu": "1376",`, "",
	)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(document, "MTU") {
		t.Errorf("MTU written for a config that carries none:\n%s", document)
	}
}

func TestMissingFieldIsRejected(t *testing.T) {
	for _, removed := range []string{
		`"client_priv_key": "` + clientPrivateKey + `",`,
		`"client_ip": "10.8.1.2",`,
		`"server_pub_key": "` + serverPublicKey + `",`,
		`"port": 55424,`,
	} {
		_, err := WgQuickFromClientJSON([]byte(awgClientJSON(removed, "")))
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("removing %q gave %v, want ErrInvalidConfig", removed, err)
		}
	}
}

func TestLineBreakInValueIsRejected(t *testing.T) {
	document := awgClientJSON(`"client_ip": "10.8.1.2",`, `"client_ip": "10.8.1.2\nTable = off",`)
	if _, err := WgQuickFromClientJSON([]byte(document)); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("got %v, want ErrInvalidConfig", err)
	}
}

func TestUnsupportedProtocolIsRejected(t *testing.T) {
	document := awgClientJSON(`"protocol": "awg",`, `"protocol": "xray",`)
	if _, err := WgQuickFromClientJSON([]byte(document)); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("got %v, want ErrInvalidConfig", err)
	}
}

func TestGarbageIsRejected(t *testing.T) {
	if _, err := WgQuickFromClientJSON([]byte("not json at all")); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("got %v, want ErrInvalidConfig", err)
	}
}

func TestAnObfuscatedWireGuardConfigCarriesItsParameters(t *testing.T) {
	document := `{
	  "protocol": "wireguard",
	  "hostName": "203.0.113.10",
	  "wireguard_config_data": {
	    "hostName": "203.0.113.10",
	    "port": 51820,
	    "client_ip": "10.8.1.2",
	    "client_priv_key": "` + clientPrivateKey + `",
	    "server_pub_key": "` + serverPublicKey + `",
	    "allowed_ips": ["0.0.0.0/0"],
	    "isObfuscationEnabled": true,
	    "Jc": "4", "Jmin": "10", "Jmax": "50",
	    "S1": "0", "S2": "0",
	    "H1": "1", "H2": "2", "H3": "3", "H4": "4"
	  }
	}`
	produced, err := WgQuickFromClientJSON([]byte(document))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, line := range []string{"Jc = 4", "Jmin = 10", "H4 = 4"} {
		if !strings.Contains(produced, line) {
			t.Errorf("missing %q in\n%s", line, produced)
		}
	}
	if _, err = FromClientJSON([]byte(document)); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

// The cases the Android module is held to as well. Skipped without the client
// checkout.
const obfuscationCasesPath = "../../../verqis-client/android/wireguard/src/test/resources/wireguard_obfuscation_cases.json"

func TestAmneziaWGIsAlwaysObfuscatedAndWireGuardByItsFlagAsOnAndroid(t *testing.T) {
	var parsed struct {
		Data  map[string]any `json:"data"`
		Cases []struct {
			Name       string `json:"name"`
			Protocol   string `json:"protocol"`
			Flag       *bool  `json:"isObfuscationEnabled"`
			Obfuscated bool   `json:"obfuscated"`
		} `json:"cases"`
	}
	clienttest.Cases(t, obfuscationCasesPath, &parsed)
	if len(parsed.Cases) == 0 {
		t.Fatal("no cases in the file")
	}

	for _, testCase := range parsed.Cases {
		t.Run(testCase.Name, func(t *testing.T) {
			data := maps.Clone(parsed.Data)
			if testCase.Flag != nil {
				data["isObfuscationEnabled"] = *testCase.Flag
			}
			document, err := json.Marshal(map[string]any{
				"protocol":                         testCase.Protocol,
				testCase.Protocol + "_config_data": data,
			})
			if err != nil {
				t.Fatal(err)
			}

			produced, err := WgQuickFromClientJSON(document)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if obfuscated := strings.Contains(produced, "Jc = 4"); obfuscated != testCase.Obfuscated {
				t.Errorf("obfuscated %v, want %v:\n%s", obfuscated, testCase.Obfuscated, produced)
			}
		})
	}
}

func TestTheTunnelFiltersForItselfOnlyWithADefaultRoute(t *testing.T) {
	cases := []struct {
		name     string
		document string
		want     bool
	}{
		{
			name:     "the whole internet",
			document: awgClientJSON(),
			want:     true,
		},
		{
			name:     "only the listed prefixes",
			document: withSplit(1, `"198.51.100.0/24"`),
			want:     false,
		},
		{
			name: "a subnet of IPv4 beside ::/0",
			// One default route anywhere is all enableFirewall looks for.
			document: awgClientJSON(`["0.0.0.0/0", "::/0"]`, `["10.0.0.0/8", "::/0"]`),
			want:     true,
		},
		{
			// Its ::/0 would have had the excluded subnet refused past the tunnel.
			name:     "everything but one IPv4 subnet, whose list makes the routes ours",
			document: withSplit(2, `"198.51.100.0/24"`),
			want:     false,
		},
		{
			name:     "everything but a subnet of each family",
			document: withSplit(2, `"198.51.100.0/24", "2001:db8::/32"`),
			want:     false,
		},
		{
			name: "routes of our own",
			document: awgClientJSON(
				`"config_version": 0,`,
				`"config_version": 0, "bypassLocalNetwork": true,`,
			),
			want: false,
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			config, err := FromClientJSON([]byte(test.document))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := tunnelServiceFilters(config); got != test.want {
				t.Errorf("tunnelServiceFilters = %v, want %v", got, test.want)
			}
		})
	}
}

func TestTrafficCoverFromReadsTheProfileAndTheTargets(t *testing.T) {
	document := awgClientJSON(
		`"config_version": 0,`,
		`"config_version": 0,
	  "trafficCover": {
	    "mode": "quiet",
	    "minSize": 128, "maxSize": 1024,
	    "minPeriod": 150, "maxPeriod": 850,
	    "quietFor": 2000,
	    "targets": ["10.8.1.1", "1.1.1.1"]
	  },`,
	)

	cover := TrafficCoverFrom([]byte(document))
	if !cover.Sendable() {
		t.Fatalf("cover = %+v, want a usable one", cover)
	}
	if cover.Plan.Mode != wgextras.CoverQuiet {
		t.Errorf("mode = %s, want quiet", cover.Plan.Mode)
	}
	if cover.Plan.MinSize != 128 || cover.Plan.MaxSize != 1024 {
		t.Errorf("sizes = %d..%d, want 128..1024", cover.Plan.MinSize, cover.Plan.MaxSize)
	}
	if cover.Plan.MinPeriod != 150*time.Millisecond || cover.Plan.MaxPeriod != 850*time.Millisecond {
		t.Errorf("cadence = %v..%v, want 150ms..850ms", cover.Plan.MinPeriod, cover.Plan.MaxPeriod)
	}
	if cover.Plan.QuietFor != 2*time.Second {
		t.Errorf("silence = %v, want 2s", cover.Plan.QuietFor)
	}
	if len(cover.Targets) != 2 || cover.Targets[0].String() != "10.8.1.1" {
		t.Errorf("targets = %v, want the gateway first", cover.Targets)
	}
	if len(cover.Source) != 1 || cover.Source[0].String() != "10.8.1.2" {
		t.Errorf("source = %v, want the address of the tunnel", cover.Source)
	}
}

func TestTrafficCoverFromFallsBackOnTheResolvers(t *testing.T) {
	document := awgClientJSON(
		`"config_version": 0,`,
		`"config_version": 0,
	  "trafficCover": {
	    "mode": "steady",
	    "minSize": 128, "maxSize": 1024,
	    "minPeriod": 150, "maxPeriod": 850
	  },`,
	)

	cover := TrafficCoverFrom([]byte(document))
	if !cover.Sendable() {
		t.Fatalf("cover = %+v, want a usable one", cover)
	}
	if len(cover.Targets) != 2 || cover.Targets[0].String() != "1.1.1.1" {
		t.Errorf("targets = %v, want the resolvers of the session", cover.Targets)
	}
}

func TestTrafficCoverFromIsEmptyWithoutAProfile(t *testing.T) {
	if cover := TrafficCoverFrom([]byte(awgClientJSON())); cover.Sendable() {
		t.Errorf("cover = %+v, want none", cover)
	}
}

func TestTrafficCoverFromRefusesWhatItCannotRead(t *testing.T) {
	for name, block := range map[string]string{
		"no mode": `{"minSize": 128, "maxSize": 1024, "minPeriod": 150, "maxPeriod": 850}`,
		"a mode nobody spells": `{"mode": "Steady", "minSize": 128, "maxSize": 1024,
		    "minPeriod": 150, "maxPeriod": 850}`,
		"no band":          `{"mode": "steady", "minPeriod": 150, "maxPeriod": 850}`,
		"band reversed":    `{"mode": "steady", "minSize": 1024, "maxSize": 128, "minPeriod": 150, "maxPeriod": 850}`,
		"no cadence":       `{"mode": "steady", "minSize": 128, "maxSize": 1024}`,
		"cadence reversed": `{"mode": "steady", "minSize": 128, "maxSize": 1024, "minPeriod": 850, "maxPeriod": 150}`,
		"silence too long": `{"mode": "quiet", "minSize": 128, "maxSize": 1024,
		    "minPeriod": 150, "maxPeriod": 850, "quietFor": 900000}`,
		"not an object": `"quiet"`,
	} {
		document := awgClientJSON(
			`"config_version": 0,`,
			`"config_version": 0, "trafficCover": `+block+`,`,
		)
		if cover := TrafficCoverFrom([]byte(document)); cover.Sendable() {
			t.Errorf("%s: cover = %+v, want none", name, cover)
		}
	}
}
