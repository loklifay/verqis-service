package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"verqis-service/internal/crashes"
	"verqis-service/internal/rpc"
)

func TestTheCrashReportCarriesFieldsOfEverySource(t *testing.T) {
	root, installs := t.TempDir(), t.TempDir()
	report := "panic: boom\n\ngoroutine 9 [running]:\nverqis-service/internal/tunnel.(*Manager).Start(0xc000010000)\n\tY:/src/internal/tunnel/manager.go:10 +0x1\n"
	if err := os.WriteFile(filepath.Join(root, "crash.log"), []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	failed, err := os.ReadFile(filepath.Join("..", "..", "internal", "crashes", "testdata", "install_failed.log"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installs, "Verqis_20261210120711.log"), failed, 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 11, 22, 4, 0, 0, time.UTC)
	programs := []crashes.ProgramCrash{{At: at, Kind: "hang", Program: "verqis_client.exe", Version: "26.12.801.0"}}

	got := crashReportOf(root, installs, programs)

	if len(got.Programs) != 1 || got.Programs[0] != (rpc.DiagnosticsProgramCrash{
		AtMillis: at.UnixMilli(), Kind: "hang", Program: "verqis_client.exe", Version: "26.12.801.0",
	}) {
		t.Errorf("the programs read %+v", got.Programs)
	}
	if got.Panics.Count != 1 || got.Panics.Function != "verqis-service/internal/tunnel.(*Manager).Start" || got.Panics.LastMillis == 0 {
		t.Errorf("the panics read %+v", got.Panics)
	}
	if len(got.Installs) != 1 || got.Installs[0].FailedPackage != "VerqisPackage" || got.Installs[0].Version != "26.12.801" {
		t.Errorf("the installs read %+v", got.Installs)
	}
}

func TestNoDirectoriesGiveAnEmptyReport(t *testing.T) {
	if got := crashReportOf("", "", nil); got.Panics.Count != 0 || got.Installs != nil || got.Programs != nil {
		t.Fatalf("nothing reads %+v", got)
	}
}

func TestAnEmptyRecordIsToldFromNoRecord(t *testing.T) {
	got := crashReportOf("", t.TempDir(), []crashes.ProgramCrash{})

	if got.Programs == nil || len(got.Programs) != 0 || got.Installs == nil || len(got.Installs) != 0 {
		t.Fatalf("an empty record reads %+v", got)
	}
}
