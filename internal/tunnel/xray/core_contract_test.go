package xray

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"verqis-service/internal/clienttest"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

// The document the client's traffic policy writes, read from the client's test
// data and skipped without the client checkout beside this repository.
const policyDocumentPath = "../../../../verqis-client/test/data/config/xray_policy_document.json"

// The same policy chained through a second server, which the core takes by a
// dialer of its own.
const chainedDocumentPath = "../../../../verqis-client/test/data/config/xray_chained_document.json"

// The shared cases of names, each as the document the client writes for it.
const nameCasesPath = "../../../../verqis-client/test/data/config/xray_name_cases.json"

func TestTheCoreTakesAChainThroughASecondServer(t *testing.T) {
	assertTheCoreStarts(t, assertTheCoreTakes(t, chainedDocumentPath))
}

// The client's copy of the core has no Lua: a script that slipped past the
// import must stop the document, not run a file found beside the service.
func TestTheCoreRefusesLuaScripts(t *testing.T) {
	documents := map[string]string{
		"routing": `{"routing": {"script": "route.lua"}, "outbounds": [{"protocol": "freedom"}]}`,
		"dns":     `{"dns": {"script": "dns.lua"}, "outbounds": [{"protocol": "freedom"}]}`,
		"noise": `{"outbounds": [{"protocol": "freedom", "streamSettings": {"finalmask": ` +
			`{"udp": [{"type": "noise", "settings": {"script": "noise.lua"}}]}}}]}`,
	}
	for name, document := range documents {
		t.Run(name, func(t *testing.T) {
			config, err := serial.DecodeJSONConfig(strings.NewReader(document))
			if err != nil {
				t.Fatal(err)
			}
			built, err := config.Build()
			if err == nil {
				var instance *core.Instance
				if instance, err = core.New(built); err == nil {
					t.Fatalf("the core took a Lua script (closing it: %v)", instance.Close())
				}
			}
			if !strings.Contains(err.Error(), "Lua scripts are not built into this core") {
				t.Fatalf("refused for another reason: %v", err)
			}
		})
	}
}

func TestTheCoreTakesWhatThePolicyWrites(t *testing.T) {
	if _, kept := assertTheCoreStarts(t, assertTheCoreTakes(t, policyDocumentPath))["fakeDns"]; !kept {
		t.Fatal("the pool of names did not survive the sanitizer")
	}
}

func TestTheCoreDecidesInTheOrderThePolicyWrites(t *testing.T) {
	instance, _ := coreOf(t, clienttest.Read(t, policyDocumentPath))
	t.Cleanup(func() { _ = instance.Close() })

	for about, c := range map[string]struct {
		name, address string
		want          string
	}{
		"a zone":                  {"shop.example.org", "", "zone:bypass#1"},
		"a zone inside another":   {"img.cdn.example.org", "", "zone:bypass"},
		"a zone before a pattern": {"ads.example.org", "", "zone:bypass#1"},
		"a zone before a pattern of its own label": {"cdn.example.org", "", "zone:bypass"},
		"a pattern":                                {"ads.example.net", "", "regex:block"},
		"the pattern after it":                     {"cdn.example.net", "", "regex:tunnel"},
		"the last pattern":                         {"track.example.net", "", "regex:block#1"},
		"a name shaped past the filter":            {"shaped.example", "", "domain:bypassDpi#1"},
		"no name of any rule":                      {"example.net", "", ""},
		"an address":                               {"", "198.51.100.7", "ip:bypass"},
		"an address of another network":            {"", "192.0.2.7", "ip:bypass#1"},
		"an address past the end of its network":   {"", "198.51.100.200", ""},
		"an address of the local network":          {"", "192.168.1.7", "local"},
		"an address of the resolver":               {"", "1.1.1.1", "resolver"},
		"a name before its address":                {"ads.example.net", "192.0.2.7", "regex:block"},
		"an address under a name no rule is about": {"example.net", "192.0.2.7", "ip:bypass#1"},
	} {
		t.Run(about, func(t *testing.T) {
			var addresses []netip.Addr
			if c.address != "" {
				addresses = append(addresses, netip.MustParseAddr(c.address))
			}

			routes, err := Explain(instance, c.name, addresses)
			if err != nil {
				t.Fatal(err)
			}

			if tag := strings.TrimPrefix(routes[0].RuleTag, "amnezia:"); tag != c.want {
				t.Errorf("%s %s was decided by %q, want %q", c.name, c.address, tag, c.want)
			}
		})
	}
}

func TestTheCoreDecidesNamesAsTheClientDoes(t *testing.T) {
	var shared struct {
		Cases []struct {
			About     string          `json:"about"`
			Asked     string          `json:"asked"`
			Direction string          `json:"direction"`
			Document  json.RawMessage `json:"document"`
		} `json:"cases"`
	}
	clienttest.Cases(t, nameCasesPath, &shared)
	if len(shared.Cases) == 0 {
		t.Fatal("no cases in the file")
	}
	for _, testCase := range shared.Cases {
		t.Run(testCase.About, func(t *testing.T) {
			instance, _ := coreOf(t, testCase.Document)
			t.Cleanup(func() { _ = instance.Close() })

			routes, err := Explain(instance, testCase.Asked, nil)
			if err != nil {
				t.Fatal(err)
			}

			direction := ""
			if routes[0].Matched {
				tag, _, _ := strings.Cut(routes[0].RuleTag, "#")
				direction = tag[strings.LastIndex(tag, ":")+1:]
			}
			if direction != testCase.Direction {
				t.Errorf("%q went %q by %q, want %q", testCase.Asked, direction, routes[0].RuleTag, testCase.Direction)
			}
		})
	}
}

// assertTheCoreStarts raises a core on the sanitized document and returns it.
// Validate drops the inbounds, where the sniffing lives, and checks no more
// than the sections build: the router refuses a repeated rule tag only here.
func assertTheCoreStarts(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	instance, document := coreOf(t, raw)
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	return document
}

func coreOf(t *testing.T, raw []byte) (*core.Instance, map[string]any) {
	t.Helper()
	document, err := decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	chosen := inboundCredentials{listen: netip.MustParseAddr(loopback), port: 10808, user: "u", password: "p"}
	if err = sanitize(document, &chosen); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	config, err := serial.DecodeJSONConfig(bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(built)
	if err != nil {
		t.Fatal(err)
	}
	return instance, document
}

// assertTheCoreTakes skips without the client checkout and returns the document
// the core accepted.
func assertTheCoreTakes(t *testing.T, path string) []byte {
	t.Helper()
	raw := clienttest.Read(t, path)
	rejection, err := Validate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if rejection != nil {
		t.Fatalf("the core refused %s %s: %s", rejection.Section, rejection.Tag, rejection.Message)
	}
	return raw
}
