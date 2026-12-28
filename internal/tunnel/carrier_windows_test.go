package tunnel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-windows/v3/services"
	"golang.org/x/sys/windows/svc"
)

func TestTheTunnelServiceExitCodeReachesTheFailureByItsOwnNumbering(t *testing.T) {
	adapter := exitReason(svc.Status{
		Win32ExitCode:           1066,
		ServiceSpecificExitCode: uint32(services.ErrorCreateWintun),
	})
	if !errors.Is(adapter, ErrAdapterFailed) {
		t.Errorf("a Wintun exit answers %v, want %v", adapter, ErrAdapterFailed)
	}
	want := FailureDetail{Stage: StageEngineExited, EngineExit: uint32(services.ErrorCreateWintun)}
	if got := FailureDetailOf(adapter); got != want {
		t.Errorf("a Wintun exit has %+v, want %+v", got, want)
	}

	want = FailureDetail{Stage: StageEngineExited, SystemError: 5}
	if got := FailureDetailOf(exitReason(svc.Status{Win32ExitCode: 5})); got != want {
		t.Errorf("a system exit has %+v, want %+v", got, want)
	}
}

func TestTheTunnelServiceRaisesTheEntryAgainOnlyWhereItsSizeFollowsTheSession(t *testing.T) {
	checkEntryMoves(t, entryMoves(t), func(t *testing.T, running *Entry) carrier {
		raised, _ := sizesFor(wgQuick(t, "10.8.1.2/32", plain, "1420", everywhere), running)
		return &serviceCarrier{entry: running, sizes: raised}
	})
}

// tunnelServiceFile is the file a running tunnel service reads and what it holds of it.
type tunnelServiceFile struct {
	written, holds uint16
	unwritable     bool
	// refusals is how many times the service turns the file down.
	refusals int
}

func (f *tunnelServiceFile) save(config *wgConfig) error {
	if f.unwritable {
		return errors.New("the disk is full")
	}
	f.written = config.Interface.MTU
	return nil
}

func (f *tunnelServiceFile) ask(string, time.Duration) error {
	if f.refusals > 0 {
		f.refusals--
		return errors.New("the tunnel service answered errno=-5")
	}
	f.holds = f.written
	return nil
}

func TestTheTunnelServiceTakesAnotherSizeOrKeepsItsOwn(t *testing.T) {
	underUplink(t, 1400, nil)
	unsized := readEntry(t, awgClientJSON())
	unsized.wireGuard.Interface.MTU = 0
	for _, test := range []struct {
		name      string
		entry     *Entry
		file      tunnelServiceFile
		next      uint16
		taken     bool
		holds     uint16
		fails     bool
		notInStep bool
	}{
		{"another size", nil, tunnelServiceFile{}, 1200, true, 1200, false, false},
		{"the uplink's", nil, tunnelServiceFile{}, 0, true, 0, false, false},
		{"another size inside a hop of its own", readEntry(t, awgClientJSON()), tunnelServiceFile{}, 1200, true, 1200, false, false},
		{"a hop sized by the session", unsized, tunnelServiceFile{}, 1200, false, 1320, false, false},
		{"a file that is not written", nil, tunnelServiceFile{unwritable: true}, 1200, false, 1320, true, false},
		{"a service that refuses once", nil, tunnelServiceFile{refusals: 1}, 1200, false, 1320, true, false},
		{"a service that refuses the way back too", nil, tunnelServiceFile{refusals: 2}, 1200, false, 1320, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			running := wgQuick(t, "10.9.0.5/32", plain, "1320", everywhere)
			raised, _ := sizesFor(running, test.entry)
			file := test.file
			file.written, file.holds = 1320, 1320
			carrier := &serviceCarrier{config: running, entry: test.entry, sizes: raised, save: file.save, ask: file.ask}

			taken, err := carrier.resize(test.next)

			if taken != test.taken || (err != nil) != test.fails || errors.Is(err, errNotPutBack) != test.notInStep {
				t.Errorf("resize = %v, %v", taken, err)
			}
			if file.holds != test.holds {
				t.Errorf("the tunnel service holds %d, want %d", file.holds, test.holds)
			}
			want := uint16(1320)
			if test.taken {
				want = test.next
			}
			if named := carrier.config.Interface.MTU; named != want {
				t.Errorf("the session is written down at %d, want %d", named, want)
			}
		})
	}
}

func TestTheTunnelServiceRoutesOnlyTheFamiliesItHasAnAddressIn(t *testing.T) {
	config := wgQuick(t, "10.8.1.2/32", plain, "1280", "10.0.0.0/8, 10.1.2.3/8, fd00::/8")
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if routes := serviceRoutes(config); !slices.Equal(routes, want) {
		t.Errorf("routes = %v, want %v", routes, want)
	}

	config.Interface.TableOff = true
	if routes := serviceRoutes(config); len(routes) != 0 {
		t.Errorf("routes under Table = off: %v", routes)
	}
}
