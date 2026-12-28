package tunnel

import (
	"bytes"
	"os"
	"testing"
)

func TestTheFileIsNotTheConfigInTheClear(t *testing.T) {
	saved := sessionStore(t)
	if err := saved.Save([]byte(sampleConfig)); err != nil {
		t.Fatalf("could not write: %v", err)
	}

	sealed, err := os.ReadFile(saved.path)
	if err != nil {
		t.Fatalf("could not read: %v", err)
	}
	if bytes.Contains(sealed, []byte("198.51.100.7")) {
		t.Error("the address of the server is on the disk in the clear")
	}
}
