package tunnel

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func sessionStore(t *testing.T) *configStore {
	t.Helper()
	return newConfigStore(filepath.Join(t.TempDir(), "nested", "session"))
}

const sampleConfig = `{"protocol":"awg","hostName":"198.51.100.7","awg_config_data":{}}`

func TestTheLastSessionSurvivesBeingWrittenDown(t *testing.T) {
	saved := sessionStore(t)
	if err := saved.Save([]byte(sampleConfig)); err != nil {
		t.Fatalf("could not write: %v", err)
	}

	// A fresh store over the same path stands for the next run of the service.
	if raw := newConfigStore(saved.path).Load(); string(raw) != sampleConfig {
		t.Errorf("loaded %q, want the config that was written", raw)
	}
}

func TestASessionWrittenOverAnotherLeavesNothingBeside(t *testing.T) {
	saved := sessionStore(t)
	if err := saved.Save([]byte(sampleConfig)); err != nil {
		t.Fatalf("could not write: %v", err)
	}
	second := `{"protocol":"awg","hostName":"203.0.113.9","awg_config_data":{}}`
	if err := saved.Save([]byte(second)); err != nil {
		t.Fatalf("could not write again: %v", err)
	}

	if raw := newConfigStore(saved.path).Load(); string(raw) != second {
		t.Errorf("loaded %q, want the config written last", raw)
	}
	entries, err := os.ReadDir(filepath.Dir(saved.path))
	if err != nil {
		t.Fatalf("could not read the directory: %v", err)
	}
	if len(entries) != 1 {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Errorf("the directory holds %v, want the document alone", names)
	}
}

func TestASessionKeptBeforeFlatOutboundsComesBackFlat(t *testing.T) {
	saved := sessionStore(t)
	nested := `{"protocol":"xray","hostName":"vpn.example.org","xray_config_data":{"config":` +
		`"{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"vpn.example.org\",` +
		`\"port\":443,\"users\":[{\"id\":\"a\"}]}]}}]}"}}`
	if err := saved.Save([]byte(nested)); err != nil {
		t.Fatalf("could not write: %v", err)
	}

	raw := newConfigStore(saved.path).Load()

	flat := `{"hostName":"vpn.example.org","protocol":"xray","xray_config_data":{"config":` +
		`"{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"vpn.example.org\",` +
		`\"id\":\"a\",\"port\":443}}]}"}}`
	if string(raw) != flat {
		t.Errorf("loaded %s, want %s", raw, flat)
	}
}

func TestNothingWrittenDownIsNoTunnel(t *testing.T) {
	if raw := sessionStore(t).Load(); raw != nil {
		t.Errorf("loaded %q over nothing", raw)
	}
}

func TestAnUnreadableSessionIsNoTunnel(t *testing.T) {
	saved := sessionStore(t)
	if err := saved.Save([]byte(sampleConfig)); err != nil {
		t.Fatalf("could not write: %v", err)
	}
	sealed, err := os.ReadFile(saved.path)
	if err != nil {
		t.Fatalf("could not read: %v", err)
	}
	if err = os.WriteFile(saved.path, sealed[:len(sealed)/2], 0o600); err != nil {
		t.Fatalf("could not truncate: %v", err)
	}

	if raw, err := saved.Read(); raw != nil || err != nil {
		t.Errorf("read %q, %v out of half a file, want nothing at once", raw, err)
	}
}

func TestAnUnsealThatDidNotFaultTheFileIsTriedAgainAFewTimes(t *testing.T) {
	saved := sessionStore(t)
	if err := saved.Save([]byte(sampleConfig)); err != nil {
		t.Fatalf("could not write: %v", err)
	}
	refusing := true
	saved.unseal = func(sealed []byte) ([]byte, error) {
		if refusing {
			return nil, errors.New("the key service is not up yet")
		}
		return unseal(sealed)
	}

	if raw, err := saved.Read(); err == nil {
		t.Fatalf("a refused unseal read as %q", raw)
	}
	refusing = false
	if raw, err := saved.Read(); err != nil || string(raw) != sampleConfig {
		t.Fatalf("read %q, %v once the unseal went through", raw, err)
	}

	refusing = true
	for range unsureUnseals {
		if _, err := saved.Read(); err == nil {
			t.Fatal("a refused unseal was given up on early")
		}
	}
	if raw, err := saved.Read(); raw != nil || err != nil {
		t.Errorf("read %q, %v after the unseal kept failing, want nothing", raw, err)
	}
}

func TestClearingTakesTheFileAway(t *testing.T) {
	saved := sessionStore(t)
	if err := saved.Save([]byte(sampleConfig)); err != nil {
		t.Fatalf("could not write: %v", err)
	}
	if err := saved.Clear(); err != nil {
		t.Fatalf("could not clear: %v", err)
	}
	if _, err := os.Stat(saved.path); !os.IsNotExist(err) {
		t.Errorf("the file is still there: %v", err)
	}
	if err := saved.Clear(); err != nil {
		t.Errorf("clearing nothing failed: %v", err)
	}
}

func TestASessionThatCouldNotBeWrittenIsWrittenOnceItCan(t *testing.T) {
	saved := sessionStore(t)
	saved.writes.Pace = quickRetry
	if err := saved.Save([]byte(sampleConfig)); err != nil {
		t.Fatalf("could not write: %v", err)
	}
	unblock := blockPath(t, saved.path)
	second := `{"protocol":"awg","hostName":"203.0.113.9","awg_config_data":{}}`

	if err := saved.Save([]byte(second)); err == nil {
		t.Fatal("a write over a directory went down")
	}
	if raw, err := saved.Read(); err != nil || string(raw) != second {
		t.Errorf("read %q, %v while the write is owed, want the config decided last", raw, err)
	}
	unblock()

	waitFor(t, "the owed write", func() bool { return string(newConfigStore(saved.path).Load()) == second })
}

func TestASessionThatWouldNotReadIsWorthAnotherRead(t *testing.T) {
	saved := sessionStore(t)
	if err := os.MkdirAll(saved.path, 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := saved.Read(); err == nil {
		t.Error("a read that failed answered no tunnel")
	}
}
