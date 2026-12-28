package tunnel

import (
	"path/filepath"
	"strings"
)

func clientDirectory(service string) string { return filepath.Dir(service) }

// ownProgramNames are the client programs the packages put beside the service.
var ownProgramNames = []string{"verqis_client"}

// samePath compares as the file system does: exactly.
func samePath(left, right string) bool { return left == right }

// underPath answers whether [program] lies under [folder], which ends with its separator.
func underPath(folder, program string) bool { return strings.HasPrefix(program, folder) }

// followChosenFolders has nothing to follow: the watcher of starts hears a
// program in a chosen folder by its path.
func (m *Manager) followChosenFolders() {}

// blockedPrograms is the list as it stands: the marker matches a blocked
// folder by what starts under it.
func (m *Manager) blockedPrograms(programs []string) []string { return programs }
