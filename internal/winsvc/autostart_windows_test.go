package winsvc

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestStartsFromTakesOnlyTheExecutableInTheDirectory(t *testing.T) {
	const directory = `C:\Program Files\Verqis`
	for command, want := range map[string]bool{
		`"C:\Program Files\Verqis\verqis_client.exe"`:           true,
		`"C:\Program Files\Verqis\verqis_client.exe" --tray`:    true,
		`"c:\program files\verqis\VERQIS_CLIENT.EXE" --tray`:    true,
		`"C:\Users\someone\Downloads\Verqis\verqis_client.exe"`: false,
		`"C:\Program Files\Verqis\bin\verqis.exe"`:              false,
		`"C:\Program Files\Verqis Other\verqis_client.exe"`:     false,
		`C:\Program Files\Verqis\verqis_client.exe`:             false,
		`"C:\Program Files\Verqis\verqis_client.exe`:            false,
		`""`: false,
		``:   false,
	} {
		if got := startsFrom(command, directory); got != want {
			t.Errorf("startsFrom(%q) = %v, want %v", command, got, want)
		}
	}
}

func TestStartsFromReadsTheDirectoryAsWritten(t *testing.T) {
	if !startsFrom(`"C:\Program Files\Verqis\verqis_client.exe"`, `C:\Program Files\Verqis\`) {
		t.Error("a trailing separator on the directory made it another one")
	}
}

const productDirectory = `C:\Program Files\Verqis`

func profiles(t *testing.T, commands map[string]string) {
	t.Helper()
	ownRecord(t)
	for profile, command := range commands {
		path := autostartEntries.usersPath + `\` + profile + `\` + runKey
		key, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		if command != "" {
			if err := key.SetStringValue(autostartValue, command); err != nil {
				t.Fatal(err)
			}
		}
		key.Close()
	}
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, autostartEntries.recordPath)
		for profile := range commands {
			for path := profile + `\` + runKey; path != ""; {
				_ = registry.DeleteKey(registry.CURRENT_USER, autostartEntries.usersPath+`\`+path)
				path = path[:max(strings.LastIndex(path, `\`), 0)]
			}
		}
		_ = registry.DeleteKey(registry.CURRENT_USER, autostartEntries.usersPath)
	})
}

func entryOf(t *testing.T, profile string) string {
	t.Helper()
	key, err := autostartEntries.openRun(profile)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	command, _, err := key.GetStringValue(autostartValue)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		t.Fatal(err)
	}
	return command
}

func TestAnUninstallRolledBackReturnsTheAutostartItRemoved(t *testing.T) {
	const (
		window   = `"C:\Program Files\Verqis\verqis_client.exe"`
		tray     = `"C:\Program Files\Verqis\verqis_client.exe" --tray`
		portable = `"D:\Tools\Verqis\verqis_client.exe"`
	)
	profiles(t, map[string]string{"S-1": window, "S-2": tray, "S-3": portable, "S-4": "", "S-5": window})

	removed, err := RemoveAutostart(productDirectory)
	if err != nil || removed != 3 {
		t.Fatalf("removed %d entries, %v, want three", removed, err)
	}
	for profile, want := range map[string]string{"S-1": "", "S-2": "", "S-3": portable} {
		if got := entryOf(t, profile); got != want {
			t.Errorf("%s starts %q after the removal, want %q", profile, got, want)
		}
	}
	key, err := autostartEntries.openRun("S-5")
	if err != nil {
		t.Fatal(err)
	}
	if err := key.SetStringValue(autostartValue, portable); err != nil {
		t.Fatal(err)
	}
	key.Close()

	if err := PutBackAutostart(); err != nil {
		t.Fatalf("PutBackAutostart: %v", err)
	}

	for profile, want := range map[string]string{
		"S-1": window, "S-2": tray, "S-3": portable, "S-4": "", "S-5": portable,
	} {
		if got := entryOf(t, profile); got != want {
			t.Errorf("%s starts %q after the rollback, want %q", profile, got, want)
		}
	}
	if _, err := registry.OpenKey(registry.CURRENT_USER, autostartEntries.recordPath, registry.QUERY_VALUE); !errors.Is(err, registry.ErrNotExist) {
		t.Errorf("the record outlived the rollback: %v", err)
	}
}

func TestAnUninstallThatWentThroughLeavesNoAutostartToReturn(t *testing.T) {
	profiles(t, map[string]string{"S-1": `"C:\Program Files\Verqis\verqis_client.exe" --tray`})
	if removed, err := RemoveAutostart(productDirectory); err != nil || removed != 1 {
		t.Fatalf("removed %d entries, %v, want one", removed, err)
	}

	if err := FinishRemovals(); err != nil {
		t.Fatalf("FinishRemovals: %v", err)
	}
	if err := PutBackAutostart(); err != nil {
		t.Fatalf("PutBackAutostart: %v", err)
	}

	if got := entryOf(t, "S-1"); got != "" {
		t.Errorf("a removed application starts %q with the machine", got)
	}
	if _, err := registry.OpenKey(registry.CURRENT_USER, autostartEntries.recordPath, registry.QUERY_VALUE); !errors.Is(err, registry.ErrNotExist) {
		t.Errorf("the record outlived the uninstall: %v", err)
	}
}
