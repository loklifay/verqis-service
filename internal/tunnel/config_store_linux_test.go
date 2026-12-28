package tunnel

import (
	"os"
	"testing"
)

func TestTheFileIsTheServicesAlone(t *testing.T) {
	saved := sessionStore(t)
	if err := saved.Save([]byte(sampleConfig)); err != nil {
		t.Fatalf("could not write: %v", err)
	}
	info, err := os.Stat(saved.path)
	if err != nil {
		t.Fatalf("could not read: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("the session is %o, want 600", mode)
	}
}
