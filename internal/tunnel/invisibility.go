package tunnel

import (
	"errors"
	"io/fs"
	"net/netip"
	"path/filepath"

	"verqis-service/internal/jsondoc"
	"verqis-service/internal/jsonstore"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/logging"
	"verqis-service/internal/netid"
	"verqis-service/internal/route"
)

func invisibilityPath(data string) string { return filepath.Join(data, "invisibility.json") }

// persistedInvisibility is the wish alone: the ports belong to a screen of a
// running client and die with the process.
type persistedInvisibility struct {
	Enabled bool `json:"enabled"`
}

// RestoreInvisibility takes down a set an earlier run left and restores the wish
// before any client can connect: a session raised at boot is one too. A wish
// that would not read is read again until it does or a client states one.
func (m *Manager) RestoreInvisibility() {
	m.invisibility.Sweep()
	saved, err := jsonstore.Read[persistedInvisibility](m.invisibilityPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case jsonstore.Unreadable(err):
		logging.Printf("invisibility: the wish could not be read, reading it again: %v", err)
		m.invisibilityChange.Lock()
		m.invisibilityUnread = true
		m.invisibilityChange.Unlock()
		m.reread(m.rereadInvisibility)
	case err != nil:
		logging.Printf("invisibility: the wish could not be read, the client restates it: %v", err)
	default:
		m.invisibility.SetWanted(saved.Enabled)
	}
}

func (m *Manager) rereadInvisibility() bool {
	m.invisibilityChange.Lock()
	defer m.invisibilityChange.Unlock()
	if !m.invisibilityUnread {
		return true
	}
	saved, err := jsonstore.Read[persistedInvisibility](m.invisibilityPath)
	if jsonstore.Unreadable(err) {
		return false
	}
	m.invisibilityUnread = false
	if err != nil {
		logging.Printf("invisibility: the wish could not be read, the client restates it: %v", err)
		return true
	}
	logging.Printf("invisibility: the stored wish was read late, restoring it")
	m.invisibility.SetWanted(saved.Enabled)
	m.emitState()
	return true
}

// SetInvisibility acts on a live session at once and is written down for the
// next boot. A failed write does not refuse it and is owed.
func (m *Manager) SetInvisibility(enabled bool) {
	m.invisibilityChange.Lock()
	m.invisibilityUnread = false
	m.invisibility.SetWanted(enabled)
	_ = m.invisibilityWrites.Put(func() error {
		return jsonstore.Save(m.invisibilityPath, persistedInvisibility{Enabled: enabled})
	})
	m.invisibilityChange.Unlock()
	m.emitState()
}

// SweepLeftovers takes down the discovery set and the session's sets an earlier
// run left.
func (m *Manager) SweepLeftovers() {
	m.discovery.Sweep()
	killswitch.SweepSessionSets()
	killswitch.SweepGuests()
}

func (m *Manager) PermitLocalPorts(ports []uint16) {
	m.invisibility.PermitPorts(ports)
	m.emitState()
}

// subnetOf is the network's own subnet, or the zero prefix where it names none.
func subnetOf(network netid.Network) netip.Prefix {
	subnet, err := netip.ParsePrefix(network.Subnet)
	if err != nil {
		return netip.Prefix{}
	}
	return subnet.Masked()
}

// sessionLocalNetworks is what the session counts as local: the bypass's set
// with the networks named by hand, else the built-in scopes.
func sessionLocalNetworks(raw []byte) []netip.Prefix {
	document, _ := jsondoc.Decode(raw)
	return sessionLocalNetworksOf(document)
}

func sessionLocalNetworksOf(document map[string]any) []netip.Prefix {
	if named := prefixList(document["localNetworks"]); len(named) > 0 {
		return named
	}
	return route.LocalScopes()
}
