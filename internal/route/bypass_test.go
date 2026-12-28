package route

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"testing"
)

// The client reads the same file in test/core/ip/local_networks_test.dart.
func TestLocalScopesAreTheClientsLocalNetworks(t *testing.T) {
	raw, err := os.ReadFile("testdata/local_networks.json")
	if err != nil {
		t.Fatal(err)
	}
	var shared struct {
		Prefixes  []string        `json:"prefixes"`
		Addresses map[string]bool `json:"addresses"`
	}
	if err := json.Unmarshal(raw, &shared); err != nil {
		t.Fatal(err)
	}

	listed := make([]string, 0, len(localScopes))
	for _, scope := range localScopes {
		listed = append(listed, scope.String())
	}
	if !slices.Equal(listed, shared.Prefixes) {
		t.Errorf("local scopes %v, the client's %v", listed, shared.Prefixes)
	}

	for text, local := range shared.Addresses {
		address := netip.MustParseAddr(text)
		inside := slices.ContainsFunc(localScopes, func(scope netip.Prefix) bool {
			return scope.Contains(address)
		})
		if inside != local {
			t.Errorf("%s local = %v, want %v", text, inside, local)
		}
	}
}
