package tunnel

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var ownPrograms = []string{`C:\Program Files\Verqis\verqis_client.exe`, `C:\Program Files\Verqis\verqis.exe`}

func TestAnOnlyTheseListCarriesTheClientToo(t *testing.T) {
	split := AppSplit{Mode: "include", Paths: []string{`C:\Bank\bank.exe`}}.keeping(ownPrograms)

	want := append([]string{`C:\Bank\bank.exe`}, ownPrograms...)
	if !slices.Equal(split.Paths, want) {
		t.Errorf("paths = %q, want %q", split.Paths, want)
	}
}

func TestAnAllButTheseListCannotTakeTheClientOut(t *testing.T) {
	split := AppSplit{
		Mode:  "exclude",
		Paths: []string{`C:\Bank\bank.exe`, `c:/program files/verqis/VERQIS_CLIENT.EXE`},
	}.keeping(ownPrograms)

	if !slices.Equal(split.Paths, []string{`C:\Bank\bank.exe`}) {
		t.Errorf("paths = %q", split.Paths)
	}
}

func TestAnAllButTheClientListIsNoSplit(t *testing.T) {
	split := AppSplit{Mode: "exclude", Paths: []string{ownPrograms[1]}}.keeping(ownPrograms)

	if split.Wanted() {
		t.Errorf("a list of the client alone still asked for something: %+v", split)
	}
}

func TestAnEmptyChoiceStaysOff(t *testing.T) {
	split := AppSplit{Mode: "include"}.keeping(ownPrograms)

	if split.Wanted() {
		t.Errorf("an empty choice asked for something: %+v", split)
	}
}

func TestTheClientProgramsAreFoundInTheClientDirectory(t *testing.T) {
	programs := ownProgramsIn("install")

	want := []string{filepath.Join("install", "verqis_client.exe"), filepath.Join("install", "bin", "verqis.exe")}
	if !slices.Equal(programs, want) {
		t.Errorf("programs = %q, want %q", programs, want)
	}
}

// WFP names programs one by one, so a blocked folder goes to the filters as
// what it holds.
func TestABlockedFolderIsHeldAsItsPrograms(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	folder := t.TempDir()
	game := filepath.Join(folder, "game.exe")
	if err := os.WriteFile(game, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	session := &adapted{stopping{standing: standing{state: StateConnected}, stopped: make(chan struct{})}}
	manager.active = session
	manager.config = fmt.Appendf(nil, `{"protocol": "awg", "blockedApps": [%q]}`, folder+`\`)
	var held []string
	manager.holdAppBlock = func(_ uint64, programs []string, _ []netip.Prefix) { held = programs }
	t.Cleanup(func() { manager.splitTunnel.FollowBlocked(nil) })

	manager.applyAppBlock(session)

	if len(held) != 1 || !strings.EqualFold(filepath.Base(held[0]), "game.exe") {
		t.Errorf("held %q, want the game in the folder", held)
	}
}
