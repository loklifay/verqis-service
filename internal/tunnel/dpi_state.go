package tunnel

// DpiState is what the client is told about winws2 beside the session,
// empty while the session asks for nothing.
type DpiState string

const (
	DpiOff      DpiState = ""
	DpiStarting DpiState = "starting"
	DpiRunning  DpiState = "running"
	DpiFailed   DpiState = "failed"

	// DpiBlocked is an antivirus holding the component back.
	DpiBlocked     DpiState = "blocked"
	DpiAbsent      DpiState = "absent"
	DpiUnsupported DpiState = "unsupported"
)
