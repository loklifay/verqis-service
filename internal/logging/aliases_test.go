package logging

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"verqis.local/netkit/redact"
	"verqis.local/netkit/redact/redacttest"
)

// forgetAliasKey puts the seam back to writing placeholders after a test.
func forgetAliasKey(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		aliasKey.Lock()
		defer aliasKey.Unlock()
		aliasKey.path, aliasKey.value = "", nil
		aliasKey.checked = time.Time{}
	})
}

func TestAliasesAgreeWithTheClient(t *testing.T) {
	corpus := redacttest.Read(t, corpusPath)
	forgetAliasKey(t)
	aliasKey.Lock()
	aliasKey.value = corpus.Key
	aliasKey.Unlock()

	for _, testCase := range corpus.Aliased {
		testCase.Check(t, Redact(testCase.Line))
	}
}

func TestTheAliasKeyOutlivesTheProcess(t *testing.T) {
	directory := t.TempDir()
	forgetAliasKey(t)

	if err := KeepAliasKey(directory); err != nil {
		t.Fatalf("no key: %v", err)
	}
	first := Redact("from 198.51.100.7")
	if err := KeepAliasKey(directory); err != nil {
		t.Fatalf("no key on the second start: %v", err)
	}

	if second := Redact("from 198.51.100.7"); second != first {
		t.Errorf("the alias changed across a start: %q, then %q", first, second)
	}
	if !regexp.MustCompile(`^from <ip:[0-9a-f]{6}>$`).MatchString(first) {
		t.Errorf("redacted = %q", first)
	}
}

func TestClearGivesTheSameAddressAnotherAlias(t *testing.T) {
	ring(t)
	directory := t.TempDir()
	forgetAliasKey(t)
	if err := KeepAliasKey(directory); err != nil {
		t.Fatalf("no key: %v", err)
	}
	before := Redact("from 198.51.100.7")

	Clear()

	if after := Redact("from 198.51.100.7"); after == before {
		t.Errorf("a cleared log still links to the one before it: %q", after)
	}
}

func TestAClearWhoseKeyStaysIsReported(t *testing.T) {
	ring(t)
	directory := t.TempDir()
	forgetAliasKey(t)
	if err := KeepAliasKey(directory); err != nil {
		t.Fatalf("no key: %v", err)
	}
	if err := os.RemoveAll(directory); err != nil {
		t.Fatal(err)
	}

	if err := Clear(); err == nil {
		t.Error("a key that could not be replaced was reported as replaced")
	}
}

func TestTheTunnelProcessFollowsTheManagersRotation(t *testing.T) {
	directory := t.TempDir()
	forgetAliasKey(t)
	if err := KeepAliasKey(directory); err != nil {
		t.Fatalf("no key: %v", err)
	}
	before := Redact("from 198.51.100.7")

	if _, err := mintAliasKey(filepath.Join(directory, aliasKeyFile)); err != nil {
		t.Fatalf("the other process could not rotate: %v", err)
	}
	aliasKey.Lock()
	aliasKey.checked = time.Now().Add(-aliasKeyRecheck)
	aliasKey.Unlock()

	if after := Redact("from 198.51.100.7"); after == before {
		t.Errorf("the rotation was not followed: %q", after)
	}
}

func TestABrokenKeyFileIsReplaced(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, aliasKeyFile)
	forgetAliasKey(t)
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatalf("could not seed the key: %v", err)
	}

	if err := KeepAliasKey(directory); err != nil {
		t.Fatalf("a broken key left the seam without one: %v", err)
	}
	if got := Redact("from 198.51.100.7"); got == "from "+redact.Placeholder {
		t.Errorf("redacted = %q", got)
	}
	if content, err := os.ReadFile(path); err != nil || len(content) != aliasKeyLength {
		t.Errorf("the key on disk is %d bytes: %v", len(content), err)
	}
}
