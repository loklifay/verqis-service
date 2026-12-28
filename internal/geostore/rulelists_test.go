package geostore

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"verqis.local/netkit/rulelist"
)

func TestARuleListIsStoredUnderTheDigestOfItsBytes(t *testing.T) {
	directory := filepath.Join(t.TempDir(), RuleListDirectoryName)
	list := rulelist.Encode([]string{"video.example"}, []string{"cdn.example"})

	digest, err := InstallRuleList(directory, Seal(list))
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if digest != rulelist.Digest(list) {
		t.Fatalf("digest = %s, want the SHA-256 of the list", digest)
	}
	stored, err := os.ReadFile(filepath.Join(directory, digest+".list"))
	if err != nil || !slices.Equal(stored, list) {
		t.Fatalf("stored = %d bytes, %v; want the list", len(stored), err)
	}
	if held := HeldRuleLists(directory); !slices.Equal(held, []string{digest}) {
		t.Fatalf("held = %v, want %s", held, digest)
	}
}

func TestWhatIsNotARuleListIsRefused(t *testing.T) {
	directory := filepath.Join(t.TempDir(), RuleListDirectoryName)

	for name, list := range map[string][]byte{
		"no header":  []byte("=video.example\n"),
		"unsorted":   []byte("#verqis-rule-list 1\n=b.example\n=a.example\n"),
		"empty file": nil,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := InstallRuleList(directory, Seal(list)); !errors.Is(err, rulelist.ErrMalformed) {
				t.Fatalf("install = %v, want ErrMalformed", err)
			}
			if held := HeldRuleLists(directory); len(held) != 0 {
				t.Fatalf("a refused list was stored: %v", held)
			}
		})
	}
}

func TestARuleListThatNoLongerMatchesItsNameIsNotHeld(t *testing.T) {
	directory := filepath.Join(t.TempDir(), RuleListDirectoryName)
	list := rulelist.Encode([]string{"video.example"}, nil)
	digest, err := InstallRuleList(directory, Seal(list))
	if err != nil {
		t.Fatalf("install: %v", err)
	}

	if err := os.WriteFile(filepath.Join(directory, digest+".list"), list[:len(list)-1], 0o600); err != nil {
		t.Fatal(err)
	}
	if held := HeldRuleLists(directory); len(held) != 0 {
		t.Fatalf("a damaged copy was reported as %v", held)
	}
}

func TestRetainingRuleListsRemovesEverythingElse(t *testing.T) {
	directory := filepath.Join(t.TempDir(), RuleListDirectoryName)
	kept, err := InstallRuleList(directory, Seal(rulelist.Encode([]string{"video.example"}, nil)))
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if _, err := InstallRuleList(directory, Seal(rulelist.Encode([]string{"music.example"}, nil))); err != nil {
		t.Fatalf("install: %v", err)
	}
	leftover := filepath.Join(directory, kept+".list.123456")
	if err := os.WriteFile(leftover, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := RetainRuleLists(directory, []string{kept, "../geo"}); err != nil {
		t.Fatalf("retain: %v", err)
	}
	if held := HeldRuleLists(directory); !slices.Equal(held, []string{kept}) {
		t.Fatalf("held = %v, want the retained list alone", held)
	}
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Fatalf("stat = %v, want the interrupted write gone", err)
	}
	if err := RetainRuleLists(filepath.Join(t.TempDir(), "absent"), nil); err != nil {
		t.Fatalf("retain over no directory = %v", err)
	}
}

func TestOnlyAWellFormedDigestNamesARuleList(t *testing.T) {
	digest := strings.Repeat("0a", 32)
	for value, want := range map[string]string{
		digest:             digest + ".list",
		digest[:63]:        "",
		"../" + digest[3:]: "",
		"A" + digest[1:]:   "",
		digest + ".list":   "",
	} {
		if got := RuleListFileName(value); got != want {
			t.Errorf("%q = %q, want %q", value, got, want)
		}
	}
}
