package apptraffic

import (
	"os"
	"testing"
)

// Needs an administrator and the network: VERQIS_LIVE_ETW=1, on the test
// laptop rather than in the gate.
func live(t *testing.T) {
	t.Helper()
	if os.Getenv("VERQIS_LIVE_ETW") != "1" {
		t.Skip("set VERQIS_LIVE_ETW=1 as an administrator")
	}
}
