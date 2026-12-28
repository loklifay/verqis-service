package killswitch

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"

	"verqis-service/internal/wfp"
)

var smokeDiscoverySublayer = windows.GUID{
	Data1: 0x6b0e2a91,
	Data2: 0x3c4d,
	Data3: 0x4f17,
	Data4: [8]byte{0x9e, 0x21, 0x5a, 0x80, 0x3d, 0x6c, 0x14, 0xb7},
}

// The blocks name LUID 1, which no interface has, so installing them refuses
// nothing on the machine running the test.
func TestWindowsAcceptsTheDiscoveryFilters(t *testing.T) {
	engine, err := wfp.Open("Verqis discovery smoke test",
		"Installs the discovery filters and takes them down again", true)
	if err != nil {
		t.Skipf("no WFP engine: %v", err)
	}
	defer engine.Close()

	application, err := wfp.CurrentApplicationID()
	if err != nil {
		t.Fatalf("could not name this executable: %v", err)
	}
	defer application.Free()

	plan := planDiscovery(1)
	err = engine.InTransaction(func() error {
		if err := engine.AddSublayer(wfp.Sublayer{
			Key:         smokeDiscoverySublayer,
			Name:        "Verqis-Discovery-Smoke",
			Description: "Taken down as the test ends",
		}); err != nil {
			return err
		}
		return addAll(engine, plan, application, lifetime{sublayer: smokeDiscoverySublayer})
	})
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip(elevationSkip)
	}
	if err != nil {
		t.Fatalf("the engine refused a discovery filter: %v", err)
	}
}
