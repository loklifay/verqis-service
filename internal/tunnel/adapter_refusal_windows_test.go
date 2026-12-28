package tunnel

import (
	"errors"
	"fmt"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"verqis-service/internal/tunnel/xray"
)

func TestARefusedAdapterNamesTheCauseWindowsGives(t *testing.T) {
	policy := fmt.Errorf("Error creating interface: %w", windows.ERROR_ACCESS_DISABLED_BY_POLICY)
	for _, c := range []struct {
		about    string
		cause    error
		setupOff bool
		want     error
	}{
		{"a policy", policy, false, ErrAdapterBlocked},
		{"a policy with the setup service off as well", policy, true, ErrAdapterBlocked},
		{"the setup service off", windows.ERROR_DEVICE_NOT_AVAILABLE, true, ErrAdapterServiceOff},
		{"another VPN on the adapter", windows.ERROR_DEVICE_NOT_AVAILABLE, false, ErrAdapterFailed},
	} {
		if got := refusalFor(c.cause, func() bool { return c.setupOff }); got != c.want {
			t.Errorf("%s answers %v, want %v", c.about, got, c.want)
		}
	}
}

func TestAPolicyReachesTheFailureFromEitherEngine(t *testing.T) {
	number := uint32(windows.ERROR_ACCESS_DISABLED_BY_POLICY)
	exited := exitReason(svc.Status{Win32ExitCode: number})
	raised := reasonOf(fmt.Errorf("%w: create tun: %w", xray.ErrAdapterFailed, windows.ERROR_ACCESS_DISABLED_BY_POLICY))

	for engine, failure := range map[string]error{"AmneziaWG": exited, "XRay": raised} {
		if !errors.Is(failure, ErrAdapterBlocked) || !errors.Is(failure, ErrAdapterFailed) {
			t.Errorf("%s answers %v, want %v", engine, failure, ErrAdapterBlocked)
		}
	}
	if got := FailureDetailOf(exited).SystemError; got != number {
		t.Errorf("the diagnostics keep error %d, want %d", got, number)
	}
}
