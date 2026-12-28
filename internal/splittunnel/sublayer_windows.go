package splittunnel

import (
	"errors"

	"golang.org/x/sys/windows"

	"verqis-service/internal/logging"
	"verqis-service/internal/wfp"
)

// The driver's WFP sublayers. The keys are compiled into it, and another client may have
// created them. Our blocking sets go here while a policy is applied, so the driver's
// verdicts on the chosen processes outweigh them.
var (
	BaselineSublayer = windows.GUID{
		Data1: 0xc78056ff,
		Data2: 0x2bc1,
		Data3: 0x4211,
		Data4: [8]byte{0xaa, 0xdd, 0x7f, 0x35, 0x8d, 0xef, 0x20, 0x2d},
	}
	DNSSublayer = windows.GUID{
		Data1: 0x60090787,
		Data2: 0xcca1,
		Data3: 0x4937,
		Data4: [8]byte{0xaa, 0xce, 0x51, 0x25, 0x6e, 0xf4, 0x81, 0xf3},
	}
)

// driverSublayers are persistent so the strict kill switch can keep its filters
// in them past this process.
var driverSublayers = []wfp.Sublayer{
	{
		Key:         BaselineSublayer,
		Name:        "Verqis-SplitTunnel-Sublayer",
		Description: "Filters that enforce a good baseline",
		Persistent:  true,
	},
	{
		Key:         DNSSublayer,
		Name:        "Verqis-SplitTunnel-DNS-Sublayer",
		Description: "DNS filters for split tunneling",
		Persistent:  true,
	},
}

// EnsureSublayers creates the driver's sublayers in a non-dynamic session, as a
// kernel driver cannot add filters to a dynamic session's objects. One left
// non-persistent while filters stand in it is used as it is.
func EnsureSublayers() error {
	engine, err := wfp.Open("Verqis split tunnel",
		"Sublayers for the split tunnel driver", false)
	if err != nil {
		return err
	}
	defer engine.Close()

	for _, wanted := range driverSublayers {
		created, err := engine.EnsureSublayer(wanted)
		if errors.Is(err, wfp.ErrNotPersistent) {
			logging.Printf("split tunnel: %v; the strict kill switch beside the driver "+
				"lives with the service until the next boot", err)
			continue
		}
		if err != nil {
			return err
		}
		if created {
			logging.Printf("split tunnel: WFP sublayer %s created", wanted.Name)
		}
	}
	return nil
}

// RemoveSublayers is the uninstall's attempt. A sublayer another product still fills stays.
func RemoveSublayers() {
	engine, err := wfp.Open("Verqis split tunnel",
		"Sublayers for the split tunnel driver", false)
	if err != nil {
		logging.Printf("split tunnel: the sublayers stay: %v", err)
		return
	}
	defer engine.Close()

	for _, sublayer := range driverSublayers {
		if err := engine.InTransaction(func() error {
			return engine.DeleteSublayer(sublayer.Key)
		}); err != nil {
			logging.Printf("split tunnel: %s stays: %v", sublayer.Name, err)
		}
	}
}
