package killswitch

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func store(t *testing.T) *Store {
	t.Helper()
	return NewStore(filepath.Join(t.TempDir(), "nested", "killswitch.json"))
}

func TestTheModeSurvivesBeingWrittenDown(t *testing.T) {
	saved := store(t)
	if err := saved.Save(Saved{
		Mode:       Strict,
		AllowedDNS: []string{"1.1.1.1", "9.9.9.9"},
		Chosen:     []string{`C:\Program Files\App\app.exe`},
	}); err != nil {
		t.Fatalf("could not write: %v", err)
	}

	// A fresh Store over the same path stands for the next run of the service.
	loaded, err := NewStore(saved.path).Load()
	if err != nil {
		t.Fatalf("could not read: %v", err)
	}
	if loaded.Mode != Strict {
		t.Errorf("mode %q, want strict", loaded.Mode)
	}
	if len(loaded.AllowedDNS) != 2 || loaded.AllowedDNS[0] != "1.1.1.1" || loaded.AllowedDNS[1] != "9.9.9.9" {
		t.Errorf("allowed DNS %v, want both resolvers", loaded.AllowedDNS)
	}
	if len(loaded.Chosen) != 1 || loaded.Chosen[0] != `C:\Program Files\App\app.exe` {
		t.Errorf("chosen %v, want the one program", loaded.Chosen)
	}
}

func TestNothingWrittenDownIsOff(t *testing.T) {
	loaded, err := store(t).Load()
	if err != nil || loaded.Mode != Off || loaded.AllowedDNS != nil || loaded.Chosen != nil {
		t.Errorf("%+v, %v; want off, nothing and no error", loaded, err)
	}
}

// A torn file is no proof the mode was turned off: the caller keeps what stands.
func TestATornStoreIsUnread(t *testing.T) {
	saved := store(t)
	if err := saved.Save(Saved{Mode: Strict}); err != nil {
		t.Fatalf("could not write: %v", err)
	}
	if err := os.WriteFile(saved.path, []byte(`{"mode":"str`), 0o600); err != nil {
		t.Fatalf("could not truncate: %v", err)
	}

	if _, err := saved.Load(); !errors.Is(err, ErrUnread) {
		t.Errorf("error %v, want %v", err, ErrUnread)
	}
}

func TestAModeNobodyKnowsIsUnread(t *testing.T) {
	saved := store(t)
	if err := os.MkdirAll(filepath.Dir(saved.path), 0o755); err != nil {
		t.Fatalf("could not make the directory: %v", err)
	}
	if err := os.WriteFile(saved.path, []byte(`{"mode":"paranoid"}`), 0o600); err != nil {
		t.Fatalf("could not write: %v", err)
	}

	if _, err := saved.Load(); !errors.Is(err, ErrUnread) {
		t.Errorf("error %v, want %v", err, ErrUnread)
	}
}

func TestTurningTheModeOffIsRemembered(t *testing.T) {
	saved := store(t)
	if err := saved.Save(Saved{Mode: Strict, AllowedDNS: []string{"1.1.1.1"}}); err != nil {
		t.Fatalf("could not write: %v", err)
	}
	if err := saved.Save(Saved{Mode: Off}); err != nil {
		t.Fatalf("could not write: %v", err)
	}

	if loaded, err := saved.Load(); err != nil || loaded.Mode != Off || len(loaded.AllowedDNS) != 0 {
		t.Errorf("%+v, %v; want off and nothing", loaded, err)
	}
}
