package zapret

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isVirusError is Windows' own word for a file an antivirus refused or took.
func isVirusError(err error) bool {
	return errors.Is(err, windows.ERROR_VIRUS_INFECTED) || errors.Is(err, windows.ERROR_VIRUS_DELETED)
}
