package tunnel

import "verqis.local/netkit/loopbind"

// The default bind listens on every interface, and Windows asks the user about
// every new test binary that does.
func init() { defaultBind = loopbind.New }
