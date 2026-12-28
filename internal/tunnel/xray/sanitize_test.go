package xray

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"verqis-service/internal/clienttest"
)

type sanitizeCases struct {
	Inbound struct {
		Listen   string `json:"listen"`
		Port     int    `json:"port"`
		User     string `json:"user"`
		Password string `json:"password"`
	} `json:"inbound"`
	Cases []struct {
		Name     string          `json:"name"`
		Inbound  string          `json:"inbound"`
		Document json.RawMessage `json:"document"`
		Expected json.RawMessage `json:"expected"`
		Refused  bool            `json:"refused"`
	} `json:"cases"`
}

func TestSanitizeAgreesWithTheAndroidModule(t *testing.T) {
	var parsed sanitizeCases
	clienttest.Cases(t, "../../../../verqis-client/android/xray/src/test/resources/xray_document_cases.json", &parsed)
	if len(parsed.Cases) == 0 {
		t.Fatal("no cases in the file")
	}
	chosen := inboundCredentials{
		listen:   netip.MustParseAddr(parsed.Inbound.Listen),
		port:     parsed.Inbound.Port,
		user:     parsed.Inbound.User,
		password: parsed.Inbound.Password,
	}

	for _, testCase := range parsed.Cases {
		t.Run(testCase.Name, func(t *testing.T) {
			document, err := decode(testCase.Document)
			if err != nil {
				t.Fatalf("unreadable document: %v", err)
			}

			inbound := &chosen
			if testCase.Inbound == "none" {
				inbound = nil
			}
			err = sanitize(document, inbound)
			if testCase.Refused {
				if !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("error = %v, want %v", err, ErrInvalidConfig)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			assertSameDocument(t, document, testCase.Expected)
		})
	}
}

func TestServerAddressesAgreeWithTheAndroidModule(t *testing.T) {
	var parsed struct {
		Cases []struct {
			Name     string         `json:"name"`
			Document map[string]any `json:"document"`
			Expected []string       `json:"expected"`
		} `json:"cases"`
	}
	clienttest.Cases(t, "../../../../verqis-client/android/xray/src/test/resources/xray_server_addresses_cases.json", &parsed)
	if len(parsed.Cases) == 0 {
		t.Fatal("no cases in the file")
	}
	for _, testCase := range parsed.Cases {
		got := serverAddresses(testCase.Document)
		if len(got) == 0 && len(testCase.Expected) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, testCase.Expected) {
			t.Errorf("%s: %v, want %v", testCase.Name, got, testCase.Expected)
		}
	}
}

// The core joins a rule's file to its asset location as LocalSystem, so only the
// device's tables and a provider's by digest may be named.
func TestARuleMayNameOnlyTheTablesThisServiceKeeps(t *testing.T) {
	digest := strings.Repeat("0f", 32)
	for reference, admitted := range map[string]bool{
		"geoip:ru":                    true,
		"ext:geoip.dat:ru":            true,
		"ext-site:geosite.dat:google": true,
		"!ext:../geo-provider/geoip-" + digest + ".dat:ir":                 true,
		"ext-domain:../geo-provider/geosite-" + digest + ".dat:ads":        true,
		"ext:../geo-provider/geoip-" + strings.ToUpper(digest) + ".dat:ir": false,
		"ext:../geo-provider/other-" + digest + ".dat:ir":                  false,
		"ext:../../secrets.dat:x":                                          false,
		`ext-ip:C:\Windows\geoip.dat:ru`:                                   false,
		"ext:../geo/../geo-provider/geoip-" + digest + ".dat:ir":           false,
	} {
		t.Run(reference, func(t *testing.T) {
			for name, raw := range map[string]string{
				"a routing rule": `{"routing": {"rules": [{"ip": [` + strconv.Quote(reference) +
					`], "outboundTag": "direct"}]}, "outbounds": [{"protocol": "freedom", "tag": "direct"}]}`,
				"a hosts key": `{"dns": {"hosts": {` + strconv.Quote(reference) + `: "127.0.0.1"}},
					"outbounds": [{"protocol": "freedom", "tag": "direct"}]}`,
			} {
				document, err := decode([]byte(raw))
				if err != nil {
					t.Fatalf("%s: unreadable document: %v", name, err)
				}
				err = sanitize(document, nil)
				if admitted && err != nil {
					t.Errorf("%s: refused: %v", name, err)
				}
				if !admitted && !errors.Is(err, ErrInvalidConfig) {
					t.Errorf("%s: error = %v, want %v", name, err, ErrInvalidConfig)
				}
			}
		})
	}
}
