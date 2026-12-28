package xray

import (
	"encoding/json"
	"net/netip"
	"testing"
	"verqis-service/internal/clienttest"
)

func TestAServersAddressGoesInAndItsPortIsChosenAsOnAndroid(t *testing.T) {
	var parsed struct {
		Address string `json:"address"`
		Cases   []struct {
			Name     string             `json:"name"`
			Document json.RawMessage    `json:"document"`
			Ports    map[string]*uint16 `json:"ports"`
			Rewrite  *struct {
				Host     string          `json:"host"`
				Expected json.RawMessage `json:"expected"`
			} `json:"rewrite"`
		} `json:"cases"`
		Together []struct {
			Name      string                `json:"name"`
			Addresses map[string]netip.Addr `json:"addresses"`
			Document  json.RawMessage       `json:"document"`
			Expected  json.RawMessage       `json:"expected"`
		} `json:"together"`
	}
	clienttest.Cases(t, "../../../../verqis-client/android/xray/src/test/resources/xray_server_rewrite_cases.json", &parsed)
	if len(parsed.Cases) == 0 || len(parsed.Together) == 0 {
		t.Fatal("no cases in the file")
	}
	address := netip.MustParseAddr(parsed.Address)

	for _, testCase := range parsed.Cases {
		t.Run(testCase.Name, func(t *testing.T) {
			document, err := decode(testCase.Document)
			if err != nil {
				t.Fatalf("unreadable document: %v", err)
			}
			for host, want := range testCase.Ports {
				port, ok := tcpPortOf(document, host)
				if want == nil && ok || want != nil && (!ok || port != *want) {
					t.Errorf("%s: port %d, %v", host, port, ok)
				}
			}
			if testCase.Rewrite == nil {
				return
			}

			rewriteServerAddresses(document, map[string]netip.Addr{testCase.Rewrite.Host: address})

			assertSameDocument(t, document, testCase.Rewrite.Expected)
		})
	}

	for _, testCase := range parsed.Together {
		t.Run(testCase.Name, func(t *testing.T) {
			document, err := decode(testCase.Document)
			if err != nil {
				t.Fatalf("unreadable document: %v", err)
			}

			rewriteServerAddresses(document, testCase.Addresses)

			assertSameDocument(t, document, testCase.Expected)
		})
	}
}
