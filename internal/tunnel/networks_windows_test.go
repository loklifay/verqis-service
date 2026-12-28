package tunnel

import "testing"

func TestOnlyTheNamesOfOurAdaptersAreOurNetworks(t *testing.T) {
	for name, want := range map[string]bool{
		"Verqis":       true,
		"Verqis 7":     true,
		"VerqisXRay":   true,
		"VerqisXRay 2": true,
		"Verqis Home":  false,
		"Verqis 2a":    false,
		"Verqis ":      false,
		"MyVerqis":     false,
		"AmneziaVPN":   false,
		"Verqis2":      false,
	} {
		if got := ownNetworkName(name); got != want {
			t.Errorf("ownNetworkName(%q) = %v, want %v", name, got, want)
		}
	}
}
