package tunnel

import (
	"path/filepath"
	"strings"

	"verqis-service/internal/winsvc"
)

func clientDirectory(service string) string { return winsvc.ClientDirectory(service) }

// ownProgramNames are the client programs in its directory: the window, and the
// console binary in `bin`, the one folder on PATH.
var ownProgramNames = []string{"verqis_client.exe", filepath.Join("bin", "verqis.exe")}

// samePath compares two Windows paths as the file system does: without case,
// and with either slash.
func samePath(left, right string) bool {
	return strings.EqualFold(backslashed(left), backslashed(right))
}

// underPath answers whether [program] lies under [folder], which ends with its separator.
func underPath(folder, program string) bool {
	return strings.HasPrefix(strings.ToLower(backslashed(program)), strings.ToLower(backslashed(folder)))
}

func backslashed(path string) string { return strings.ReplaceAll(path, "/", `\`) }

// followChosenFolders: the driver and the kill switch name each program in a
// chosen folder, so a program the folder gains or loses is put to both.
func (m *Manager) followChosenFolders() { m.splitTunnel.OnFoldersMoved = m.foldersMoved }

func (m *Manager) foldersMoved() {
	m.killSwitch.ProgramsMoved()
	m.mutex.Lock()
	active := m.active
	m.mutex.Unlock()
	if active == nil {
		return
	}
	if session, ok := m.sessionOf(active); ok {
		if err := m.applyAppSplit(active, session); err != nil {
			m.failSplitTunnel(err, session)
		}
		m.applyAppBlock(active)
	}
}

// blockedPrograms puts each blocked folder's programs in its place for the
// filters, which name programs one by one, and follows the folders. Nil ends it.
func (m *Manager) blockedPrograms(programs []string) []string {
	return m.splitTunnel.FollowBlocked(programs)
}
