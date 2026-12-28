package jsonstore

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// renameFor bounds the retries of a rename over a document someone has open:
// a reader in this process, the indexer or an antivirus scanning the last
// write. Windows refuses the replace for as long as that handle stays.
const renameFor = 500 * time.Millisecond

func rename(from, to string) error {
	deadline := time.Now().Add(renameFor)
	pause := time.Millisecond
	for {
		err := os.Rename(from, to)
		if err == nil || !busy(err) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(pause)
		pause = min(2*pause, 50*time.Millisecond)
	}
}

func busy(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}
