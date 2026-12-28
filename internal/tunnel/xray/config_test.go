package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// document is a VLESS + Reality client document trimmed to what the translation
// touches.
func document(overrides ...string) string {
	text := `{
	  "log": {"loglevel": "error"},
	  "inbounds": [
	    {
	      "listen": "10.33.0.2",
	      "port": 10808,
	      "protocol": "socks",
	      "settings": {"udp": true}
	    }
	  ],
	  "outbounds": [
	    {
	      "protocol": "vless",
	      "settings": {"address": "vpn.example.org", "port": 443},
	      "streamSettings": {
	        "network": "tcp",
	        "security": "reality",
	        "realitySettings": {"fingerprint": "Mozilla/5.0", "serverName": "www.googletagmanager.com"}
	      }
	    }
	  ]
	}`
	for index := 0; index+1 < len(overrides); index += 2 {
		text = strings.Replace(text, overrides[index], overrides[index+1], 1)
	}
	return text
}

// clientJSON is the object the tunnel channel sends, as the Android side
// receives it.
func clientJSON(inner string, overrides ...string) string {
	encoded, err := json.Marshal(inner)
	if err != nil {
		panic(err)
	}
	text := `{
	  "protocol": "xray",
	  "description": "Test server",
	  "hostName": "vpn.example.org",
	  "dns1": "1.1.1.1",
	  "dns2": "1.0.0.1",
	  "config_version": 0,
	  "xray_config_data": {"config": ` + string(encoded) + `}
	}`
	for index := 0; index+1 < len(overrides); index += 2 {
		text = strings.Replace(text, overrides[index], overrides[index+1], 1)
	}
	return text
}

// params are deterministic stand-ins for the free port, the secret and the
// resolver.
func params() Params {
	counter := 0
	return Params{
		FreePort: func() (int, error) { return 51234, nil },
		Secret: func(bytes int) (string, error) {
			counter++
			return fmt.Sprintf("secret%d-%d", counter, bytes), nil
		},
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		},
	}
}

func parsed(t *testing.T, raw string) (*Config, map[string]any) {
	t.Helper()
	config, err := Parse([]byte(raw), params())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err = json.Unmarshal(config.Document, &out); err != nil {
		t.Fatalf("the document is not JSON: %v", err)
	}
	return config, out
}

func inbound(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	inbounds, ok := out["inbounds"].([]any)
	if !ok || len(inbounds) == 0 {
		t.Fatal("no inbounds in the document")
	}
	entry, ok := inbounds[0].(map[string]any)
	if !ok {
		t.Fatal("the inbound is not an object")
	}
	return entry
}

func outbound(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	outbounds, ok := out["outbounds"].([]any)
	if !ok || len(outbounds) == 0 {
		t.Fatal("no outbounds in the document")
	}
	entry, ok := outbounds[0].(map[string]any)
	if !ok {
		t.Fatal("the outbound is not an object")
	}
	return entry
}

func TestSocksInboundGetsAFreePortAndAPassword(t *testing.T) {
	config, out := parsed(t, clientJSON(document()))

	if config.SocksPort != 51234 {
		t.Errorf("socks port = %d, want 51234", config.SocksPort)
	}
	if config.SocksUser == "" || config.SocksPassword == "" {
		t.Fatal("no credentials were generated")
	}
	if got := config.ProxyURL(); !strings.HasPrefix(got, "socks5://") ||
		!strings.HasSuffix(got, "@127.0.0.1:51234") {
		t.Errorf("proxy url = %q", got)
	}

	entry := inbound(t, out)
	if entry["listen"] != "127.0.0.1" {
		t.Errorf("listen = %v, want 127.0.0.1", entry["listen"])
	}
	settings, _ := entry["settings"].(map[string]any)
	if settings["auth"] != "password" {
		t.Errorf("auth = %v, want password", settings["auth"])
	}
	accounts, _ := settings["accounts"].([]any)
	if len(accounts) != 1 {
		t.Fatalf("accounts = %v, want one", accounts)
	}
	account, _ := accounts[0].(map[string]any)
	if account["user"] != config.SocksUser || account["pass"] != config.SocksPassword {
		t.Errorf("account %v does not match the reported credentials", account)
	}
}

func TestAChainCountsItsLastServerAlone(t *testing.T) {
	config, _ := parsed(t, clientJSON(document(
		`"outbounds": [`,
		`"outbounds": [
	    {"protocol": "vless", "tag": "last", "settings": {"address": "198.51.100.7", "port": 443},
	     "streamSettings": {"sockopt": {"dialerProxy": "entry~2"}}},
	    {"protocol": "vless", "tag": "entry~2", "settings": {"address": "198.51.100.8", "port": 443},
	     "streamSettings": {"sockopt": {"dialerProxy": "entry"}}},
	    {"protocol": "vless", "tag": "entry", "settings": {"address": "198.51.100.9", "port": 443}},`,
	)))

	if slices.Contains(config.RemoteTags, "entry") || slices.Contains(config.RemoteTags, "entry~2") {
		t.Errorf("remote tags = %v, the servers before the last count its bytes again", config.RemoteTags)
	}
	if !slices.Contains(config.RemoteTags, "last") {
		t.Errorf("remote tags = %v, want the last server", config.RemoteTags)
	}
}

// A REALITY connection cut by the network must not count as answering, because
// tun2socks answers applications into the adapter on its own.
func TestOnlyTheOutboundsToTheServerCountAsAnswers(t *testing.T) {
	config, out := parsed(t, clientJSON(document(
		`"outbounds": [`,
		`"outbounds": [
	    {"protocol": "freedom", "tag": "direct"},
	    {"protocol": "blackhole", "tag": "block"},
	    {"protocol": "dns", "tag": "dns-out"},`,
	)))

	if len(config.RemoteTags) != 1 || config.RemoteTags[0] == "direct" {
		t.Errorf("remote tags = %v, want the vless outbound alone", config.RemoteTags)
	}
	if config.OutboundTags != nil {
		t.Errorf("outbound tags = %v, want none outside the proxy mode", config.OutboundTags)
	}
	policy, _ := out["policy"].(map[string]any)
	system, _ := policy["system"].(map[string]any)
	if system["statsOutboundUplink"] != true || system["statsOutboundDownlink"] != true {
		t.Errorf("the core counts no outbound traffic: %v", policy)
	}
	if system["statsInboundUplink"] != true || config.InboundTag == "" ||
		inbound(t, out)["tag"] != config.InboundTag {
		t.Errorf("the port's own counter is not named: tag %q, %v", config.InboundTag, policy)
	}
}

func TestTheTunnelGoesByTheOutboundsTheClientNames(t *testing.T) {
	inner := document(
		`"outbounds": [`,
		`"outbounds": [
	    {"protocol": "vless", "tag": "eu-main", "settings": {"address": "198.51.100.7", "port": 443}},
	    {"protocol": "vless", "tag": "eu-spare", "settings": {"address": "198.51.100.8", "port": 443}},
	    {"protocol": "vless", "tag": "sel-video", "settings": {"address": "198.51.100.9", "port": 443}},
	    {"protocol": "freedom", "tag": "direct"},`,
	)
	for _, testCase := range []struct {
		about, named string
		want         []string
	}{
		{"one server beside a selector's", `["eu-main"]`, []string{"eu-main"}},
		{"every server of a balancer", `["eu-main", "eu-spare"]`, []string{"eu-main", "eu-spare"}},
		{"a tag that reaches no server", `["direct"]`, nil},
		{"a client that names none", `[]`, nil},
	} {
		t.Run(testCase.about, func(t *testing.T) {
			config, _ := parsed(t, clientJSON(inner, `"xray_config_data": {`, `"xray_config_data": {"tunnelOutbounds": `+testCase.named+`, `))

			want := testCase.want
			if want == nil {
				want = config.RemoteTags
			}
			if !slices.Equal(config.TunnelTags, want) {
				t.Errorf("tunnel tags = %v, want %v", config.TunnelTags, want)
			}
			if !slices.Contains(config.RemoteTags, "sel-video") {
				t.Errorf("remote tags = %v, want the selector counted still", config.RemoteTags)
			}
		})
	}
}

func TestHostNameIsReplacedByItsAddress(t *testing.T) {
	config, _ := parsed(t, clientJSON(document()))

	if config.Endpoint.String() != "198.51.100.7" {
		t.Errorf("endpoint = %v", config.Endpoint)
	}
	if strings.Contains(string(config.Document), "vpn.example.org") {
		t.Error("the host name is still in the document")
	}
	if !strings.Contains(string(config.Document), "198.51.100.7") {
		t.Error("the address did not reach the document")
	}
}

func TestHysteriaHostNameIsReplacedInItsFlatSettings(t *testing.T) {
	_, out := parsed(t, clientJSON(document(
		`"protocol": "vless"`, `"protocol": "hysteria"`,
		`{"address": "vpn.example.org", "port": 443}`,
		`{"version": 2, "address": "vpn.example.org", "port": 443}`,
	)))

	settings, _ := outbound(t, out)["settings"].(map[string]any)
	if settings["address"] != "198.51.100.7" {
		t.Errorf("address = %v, want the resolved one", settings["address"])
	}
}

func TestLegacyValuesArePatched(t *testing.T) {
	config, _ := parsed(t, clientJSON(document()))
	text := string(config.Document)

	if strings.Contains(text, "Mozilla/5.0") {
		t.Error("the browser fingerprint survived")
	}
	if strings.Contains(text, "10.33.0.2") {
		t.Error("the legacy listen address survived")
	}
}

func TestTheServerNameIsNotTurnedIntoAnAddress(t *testing.T) {
	asItself := document(
		`"serverName": "www.googletagmanager.com"`,
		`"serverName": "vpn.example.org"`,
	)

	_, out := parsed(t, clientJSON(asItself))

	stream, _ := outbound(t, out)["streamSettings"].(map[string]any)
	reality, _ := stream["realitySettings"].(map[string]any)
	if reality["serverName"] != "vpn.example.org" {
		t.Errorf("serverName = %v, want the name the config chose", reality["serverName"])
	}

	settings, _ := outbound(t, out)["settings"].(map[string]any)
	if settings["address"] != "198.51.100.7" {
		t.Errorf("address = %v, want the resolved one", settings["address"])
	}
}

func TestATLSServerKeepsItsNameAfterTheAddressReplacesIt(t *testing.T) {
	_, out := parsed(t, clientJSON(document(
		`"network": "tcp"`, `"network": "ws"`,
		`"security": "reality",
	        "realitySettings": {"fingerprint": "Mozilla/5.0", "serverName": "www.googletagmanager.com"}`,
		`"security": "tls"`,
	)))

	stream, _ := outbound(t, out)["streamSettings"].(map[string]any)
	tls, _ := stream["tlsSettings"].(map[string]any)
	if tls["serverName"] != "vpn.example.org" {
		t.Errorf("serverName = %v, want the host name the address replaced", tls["serverName"])
	}
}

func TestAPlainWebSocketKeepsItsHostAfterTheAddressReplacesIt(t *testing.T) {
	_, out := parsed(t, clientJSON(document(
		`"network": "tcp"`, `"network": "ws", "wsSettings": {"path": "/ws"}`,
		`"security": "reality",
	        "realitySettings": {"fingerprint": "Mozilla/5.0", "serverName": "www.googletagmanager.com"}`,
		`"security": "none"`,
	)))

	stream, _ := outbound(t, out)["streamSettings"].(map[string]any)
	ws, _ := stream["wsSettings"].(map[string]any)
	if ws["host"] != "vpn.example.org" || ws["path"] != "/ws" {
		t.Errorf("wsSettings = %v, want the host name beside the path", ws)
	}
}

func TestANameTheConfigChoseIsNotReplaced(t *testing.T) {
	_, out := parsed(t, clientJSON(document(
		`"security": "reality",
	        "realitySettings": {"fingerprint": "Mozilla/5.0", "serverName": "www.googletagmanager.com"}`,
		`"security": "tls", "tlsSettings": {"serverName": "front.example.net"}`,
	)))

	stream, _ := outbound(t, out)["streamSettings"].(map[string]any)
	tls, _ := stream["tlsSettings"].(map[string]any)
	if tls["serverName"] != "front.example.net" {
		t.Errorf("serverName = %v, want the one the config chose", tls["serverName"])
	}
}

func TestTheInboundCarriesDatagramsWhateverTheDocumentSaid(t *testing.T) {
	_, out := parsed(t, clientJSON(document(`"settings": {"udp": true}`, `"settings": {}`)))

	settings, _ := inbound(t, out)["settings"].(map[string]any)
	if settings["udp"] != true {
		t.Errorf("udp = %v, want the inbound to take UDP ASSOCIATE", settings["udp"])
	}
}

func TestDnsAndMtu(t *testing.T) {
	config, _ := parsed(t, clientJSON(document()))

	if len(config.DNS) != 2 || config.DNS[0].String() != "1.1.1.1" {
		t.Errorf("dns = %v", config.DNS)
	}
	if config.MTU != DefaultMTU {
		t.Errorf("mtu = %d, want the default %d", config.MTU, DefaultMTU)
	}
}

func TestShadowSocksArrivesUnderItsOwnKey(t *testing.T) {
	raw := clientJSON(
		document(`"protocol": "vless"`, `"protocol": "shadowsocks"`),
		`"protocol": "xray"`, `"protocol": "ssxray"`,
		`"xray_config_data"`, `"ssxray_config_data"`,
	)

	if _, err := Parse([]byte(raw), params()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	cases := map[string]string{
		"an unknown protocol":   clientJSON(document(), `"protocol": "xray"`, `"protocol": "awg"`),
		"no config data":        `{"protocol": "xray", "hostName": "vpn.example.org"}`,
		"a document of nothing": clientJSON("not json at all"),
		"no outbounds": clientJSON(
			document(`"outbounds"`, `"outbounds_typo"`),
		),
		"no socks inbound": clientJSON(
			document(`"protocol": "socks"`, `"protocol": "http"`),
		),
		"no host name": clientJSON(document(), `"hostName": "vpn.example.org",`, ``),
	}

	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(raw), params())
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("error = %v, want %v", err, ErrInvalidConfig)
			}
		})
	}
}

func TestUnresolvableHostIsItsOwnFailure(t *testing.T) {
	broken := params()
	broken.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("no such host")
	}

	_, err := Parse([]byte(clientJSON(document())), broken)
	if !errors.Is(err, ErrUnresolved) {
		t.Fatalf("error = %v, want %v", err, ErrUnresolved)
	}
}

func TestAnAttemptCalledOffEndsTheLookupOfItsServer(t *testing.T) {
	waiting := params()
	attempt, cancel := context.WithCancel(context.Background())
	waiting.Context = attempt
	waiting.Resolve = func(ctx context.Context, _ string) ([]netip.Addr, error) {
		cancel()
		<-ctx.Done()
		return nil, ctx.Err()
	}

	_, err := Parse([]byte(clientJSON(document())), waiting)
	if !errors.Is(err, ErrUnresolved) {
		t.Fatalf("error = %v, want %v", err, ErrUnresolved)
	}
}

func TestEveryServerOfABalancerIsResolvedAndNamed(t *testing.T) {
	resolving := params()
	resolving.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "vpn.example.org":
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		case "spare.example.org":
			return []netip.Addr{netip.MustParseAddr("198.51.100.8")}, nil
		}
		return nil, errors.New("no such host")
	}
	raw := clientJSON(document(`"outbounds": [`, `"outbounds": [
	    {"protocol": "trojan", "tag": "spare", "settings": {"address": "spare.example.org", "port": 443}},
	    {"protocol": "hysteria", "tag": "gone", "settings": {"address": "gone.example.org", "port": 443}},
	    {"protocol": "vless", "tag": "same", "settings": {"address": "203.0.113.5", "port": 443}},`))

	config, err := Parse([]byte(raw), resolving)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := []netip.Addr{
		netip.MustParseAddr("198.51.100.7"),
		netip.MustParseAddr("198.51.100.8"),
		netip.MustParseAddr("203.0.113.5"),
	}
	if !slices.Equal(config.Endpoints, want) {
		t.Errorf("endpoints = %v, want %v", config.Endpoints, want)
	}
	if config.Endpoint != want[0] {
		t.Errorf("endpoint = %v, want the host's %v", config.Endpoint, want[0])
	}
	text := string(config.Document)
	if !strings.Contains(text, `"address":"198.51.100.8"`) {
		t.Errorf("the spare server was not rewritten to its address: %s", text)
	}
	if !strings.Contains(text, `"gone.example.org"`) {
		t.Errorf("the server that did not resolve lost its name: %s", text)
	}
}

func TestTheHostInAnotherCaseIsTheSameServer(t *testing.T) {
	var asked []string
	resolving := params()
	resolving.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		asked = append(asked, host)
		if len(asked) > 1 {
			return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
	}
	raw := clientJSON(document(`"address": "vpn.example.org"`, `"address": "VPN.Example.org"`))

	config, err := Parse([]byte(raw), resolving)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(asked) != 1 {
		t.Errorf("asked for %v, want the host once", asked)
	}
	want := []netip.Addr{netip.MustParseAddr("198.51.100.7")}
	if !slices.Equal(config.Endpoints, want) {
		t.Errorf("endpoints = %v, want %v", config.Endpoints, want)
	}
	if !strings.Contains(string(config.Document), `"address":"198.51.100.7"`) {
		t.Errorf("the server was not rewritten to the host's address: %s", config.Document)
	}
}

// The running session reached the host at .7. A lookup now would answer .9.
func TestAChangeKeepsTheAddressesOfTheNamesTheSessionReachedAndLooksUpTheRest(t *testing.T) {
	var asked []string
	resolving := params()
	resolving.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		asked = append(asked, host)
		return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil
	}
	resolving.Resolved = map[string]netip.Addr{"vpn.example.org": netip.MustParseAddr("198.51.100.7")}
	raw := clientJSON(document(`"outbounds": [`, `"outbounds": [
	    {"protocol": "trojan", "tag": "sel-1", "settings": {"address": "Spare.example.org", "port": 443}},`))

	config, err := Parse([]byte(raw), resolving)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !slices.Equal(asked, []string{"Spare.example.org"}) {
		t.Errorf("asked for %v, want only the name the session did not reach", asked)
	}
	want := []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("198.51.100.9")}
	if !slices.Equal(config.Endpoints, want) {
		t.Errorf("endpoints = %v, want %v", config.Endpoints, want)
	}
	if got := config.Resolved["spare.example.org"]; got != want[1] {
		t.Errorf("the new name is kept as %v, want %v", got, want[1])
	}
}

// The client's probe chose among the name's addresses, and the name stays the TLS name.
func TestTheAddressThatAnsweredTheClientIsDialledUnderTheName(t *testing.T) {
	var asked []string
	answered := params()
	answered.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		asked = append(asked, host)
		return []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("198.51.100.8")}, nil
	}
	answered.Answering = netip.MustParseAddr("198.51.100.8")
	raw := clientJSON(document(
		`"security": "reality",
	        "realitySettings": {"fingerprint": "Mozilla/5.0", "serverName": "www.googletagmanager.com"}`,
		`"security": "tls"`,
	))

	config, err := Parse([]byte(raw), answered)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(asked) != 0 {
		t.Errorf("asked for %v, want the answer the client had", asked)
	}
	if config.Endpoint != answered.Answering {
		t.Errorf("endpoint = %v, want %v", config.Endpoint, answered.Answering)
	}
	var out map[string]any
	if err = json.Unmarshal(config.Document, &out); err != nil {
		t.Fatalf("the document is not JSON: %v", err)
	}
	stream, _ := outbound(t, out)["streamSettings"].(map[string]any)
	tls, _ := stream["tlsSettings"].(map[string]any)
	if tls["serverName"] != "vpn.example.org" {
		t.Errorf("serverName = %v, want the name the address stands for", tls["serverName"])
	}
}

func TestTheAddressThatAnsweredIsNotGuessedAmongServers(t *testing.T) {
	resolving := params()
	resolving.Answering = netip.MustParseAddr("192.0.2.1")
	raw := clientJSON(document(`"outbounds": [`, `"outbounds": [
	    {"protocol": "trojan", "tag": "spare", "settings": {"address": "spare.example.org", "port": 443}},`))

	config, err := Parse([]byte(raw), resolving)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if slices.Contains(config.Endpoints, resolving.Answering) {
		t.Errorf("endpoints = %v, want each server looked up", config.Endpoints)
	}
}

func TestTheSecondFamilyIsRefusedUnlessTheClientSaysOtherwise(t *testing.T) {
	for mode, want := range map[string]IPv6Family{
		"":       IPv6Refused,
		"block":  IPv6Refused,
		"bypass": IPv6Bypassed,
		"tunnel": IPv6Tunneled,
	} {
		overrides := []string{}
		if mode != "" {
			overrides = []string{`"config_version": 0`, `"config_version": 0, "ipv6Mode": "` + mode + `"`}
		}
		config, _ := parsed(t, clientJSON(document(), overrides...))
		if config.IPv6 != want {
			t.Errorf("ipv6Mode %q = %d, want %d", mode, config.IPv6, want)
		}
	}
}
