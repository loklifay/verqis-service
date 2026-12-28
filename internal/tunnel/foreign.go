package tunnel

import (
	"slices"
	"strings"

	"verqis-service/internal/logging"
	"verqis-service/internal/route"
	"verqis-service/internal/tunnel/xray"
)

// OwnAdapter claims the interfaces of this service: the one the session runs
// on, and any carrying the name either engine gives its adapter. A capture of
// our own would be a session warning about itself.
func OwnAdapter(luid uint64) func(route.Interface) bool {
	return func(entry route.Interface) bool {
		return (luid != 0 && entry.LUID == luid) ||
			entry.Name == Name || entry.Name == xray.AdapterName
	}
}

// foreignTunnels reads which other tunnels take the traffic, logs when that
// changes and says whether it differs from what the last state carried.
func (m *Manager) foreignTunnels() ([]route.Capture, bool) {
	var luid uint64
	if active := m.activeBackend(); active != nil {
		luid = active.adapterLUID()
	}
	found, err := m.readCaptures(OwnAdapter(luid))
	if err != nil {
		logging.Printf("the routes of other tunnels could not be read: %v", err)
		return nil, false
	}

	m.mutex.Lock()
	changed := !slices.Equal(found, m.foreign)
	m.foreign = found
	m.mutex.Unlock()
	if !changed {
		return found, false
	}
	if len(found) == 0 {
		logging.Printf("no other tunnel takes the traffic any more")
		return found, true
	}
	names := make([]string, 0, len(found))
	for _, capture := range found {
		names = append(names, capture.Name)
	}
	logging.Printf("other tunnels take the traffic: %s", strings.Join(names, ", "))
	return found, true
}

// checkForeignTunnels re-sends the state when a tunnel came or went beside the
// session, in any state: the client names it under a failure too.
func (m *Manager) checkForeignTunnels() {
	if _, changed := m.foreignTunnels(); changed && m.OnChange != nil {
		m.OnChange()
	}
}
