package splittunnel

import "strings"

// ProgramLimit bounds what one list hands the driver and the kill switch,
// single programs and the contents of folders together, so a whole drive does not
// put tens of thousands of paths into one filter.
const ProgramLimit = 2048

// IsFolder reads the screen's mark of a folder, a trailing separator, which
// the path of a file never has.
func IsFolder(path string) bool {
	return strings.HasSuffix(path, `\`) || strings.HasSuffix(path, "/")
}

type Folder struct {
	// Path as the client spelled it.
	Path string `json:"path"`

	// Programs found in it, none for a folder that is gone or unreadable.
	Programs int `json:"programs"`

	// Truncated: [ProgramLimit] left some of them out.
	Truncated bool `json:"truncated,omitempty"`
}
