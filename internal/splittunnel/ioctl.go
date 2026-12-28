// Package splittunnel drives the Mullvad split tunnel driver: redirecting a socket
// needs a kernel-mode callout, which user-mode WFP cannot register.
package splittunnel

// Fixed by the driver's build, part of every control code.
const (
	deviceType     = 0x8000
	fileAnyAccess  = 0
	methodBuffered = 0
	methodNeither  = 3
)

// ctlCode is the DDK's CTL_CODE. The method matters: a buffered buffer handed to a
// METHOD_NEITHER handler corrupts kernel memory silently.
func ctlCode(function, method uint32) uint32 {
	return deviceType<<16 | fileAnyAccess<<14 | function<<2 | method
}

// The driver's control codes, in the upstream header's order.
var (
	ioctlInitialize          = ctlCode(1, methodNeither)
	ioctlDequeueEvent        = ctlCode(2, methodBuffered)
	ioctlRegisterProcesses   = ctlCode(3, methodBuffered)
	ioctlRegisterIPAddresses = ctlCode(4, methodBuffered)
	ioctlGetIPAddresses      = ctlCode(5, methodBuffered)
	ioctlSetConfiguration    = ctlCode(6, methodBuffered)
	ioctlGetConfiguration    = ctlCode(7, methodBuffered)
	ioctlClearConfiguration  = ctlCode(8, methodNeither)
	ioctlGetState            = ctlCode(9, methodBuffered)
	ioctlQueryProcess        = ctlCode(10, methodBuffered)
	ioctlReset               = ctlCode(11, methodNeither)
)

// State is what GET_STATE answers. The driver refuses most requests outside their state.
type State int32

const (
	StateUnknown     State = -1
	StateNone        State = 0
	StateStarted     State = 1
	StateInitialized State = 2
	StateReady       State = 3
	StateRunning     State = 4
	StateZombie      State = 5
)

func (s State) String() string {
	switch s {
	case StateNone:
		return "none"
	case StateStarted:
		return "started"
	case StateInitialized:
		return "initialized"
	case StateReady:
		return "ready"
	case StateRunning:
		return "running"
	case StateZombie:
		return "zombie"
	default:
		return "unknown"
	}
}
