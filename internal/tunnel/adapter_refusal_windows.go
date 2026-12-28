package tunnel

import (
	"errors"

	"golang.org/x/sys/windows"

	"verqis-service/internal/logging"
	"verqis-service/internal/winsvc"
)

// networkSetupService finishes every new adapter, disabled it leaves Wintun a device that never starts.
const networkSetupService = "NetSetupSvc"

func adapterRefusal(cause error) error {
	return refusalFor(cause, func() bool {
		disabled, err := winsvc.Disabled(networkSetupService)
		if err != nil {
			logging.Printf("whether the Network Setup Service is disabled did not read: %v", err)
		}
		return disabled
	})
}

// refusalFor names the cause of a failed adapter where Windows gives one away.
func refusalFor(cause error, setupOff func() bool) error {
	switch {
	case errors.Is(cause, windows.ERROR_ACCESS_DISABLED_BY_POLICY):
		return ErrAdapterBlocked
	case setupOff():
		return ErrAdapterServiceOff
	default:
		return ErrAdapterFailed
	}
}
