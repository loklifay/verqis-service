package crashes

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"verqis-service/internal/sparsefile"
)

const twoReports = `panic: runtime error: index out of range [3] with length 3

goroutine 41 [running]:
verqis-service/internal/wgconf.parsePeer({0xc0001a2000, 0x2c}, 0xc0000a4180)
	Y:/src/internal/wgconf/parser.go:212 +0x5a8
verqis-service/internal/wgconf.Parse({0xc0001a2000, 0x400})
	Y:/src/internal/wgconf/parser.go:88 +0x1f0
created by verqis-service/internal/tunnel.(*Controller).Start in goroutine 12
	Y:/src/internal/tunnel/controller.go:501 +0x2b5
fatal error: concurrent map writes

goroutine 7 gp=0xc000102380 m=4 mp=0xc000080008 [running]:
runtime.throw({0x1404bd2?, 0x0?})
	C:/go/src/runtime/panic.go:1101 +0x4d
runtime.mapassign_faststr(0x12a8f60, 0xc0000b2030, {0xc00001e0f0, 0x9})
	C:/go/src/runtime/map_faststr.go:223 +0x30e
verqis-service/internal/route.(*Ledger).Record(0xc0000c4000, {0xc00001e0f0, 0x9})
	Y:/src/internal/route/ledger.go:77 +0x88

goroutine 1 [chan receive]:
main.main()
	Y:/src/cmd/verqis-service/main.go:40 +0x2c
`

func TestTheLastReportNamesItsKindAndFirstOwnFrameWithoutArguments(t *testing.T) {
	panics := parsePanics(twoReports)

	want := Panics{Count: 2, Kind: "fatal error", Function: "verqis-service/internal/route.(*Ledger).Record"}
	if panics != want {
		t.Fatalf("the reports read %+v, want %+v", panics, want)
	}
}

func TestAPanicIsNamedByTheFrameThatRaisedIt(t *testing.T) {
	first, _, _ := strings.Cut(twoReports, "fatal error")
	panics := parsePanics(first)

	if panics.Kind != "panic" || panics.Function != "verqis-service/internal/wgconf.parsePeer" {
		t.Fatalf("the report reads %+v", panics)
	}
}

func TestNoCrashLogIsNoPanic(t *testing.T) {
	if panics := ReadPanics(t.TempDir()); panics != (Panics{}) {
		t.Fatalf("an empty directory reads %+v", panics)
	}
}

func TestTheCrashLogTimeIsTheLastReports(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crash.log")
	if err := os.WriteFile(path, []byte(twoReports), 0o600); err != nil {
		t.Fatal(err)
	}
	written := time.Date(2026, 12, 11, 9, 30, 0, 0, time.UTC)
	if err := os.Chtimes(path, written, written); err != nil {
		t.Fatal(err)
	}

	if panics := ReadPanics(dir); panics.Count != 2 || !panics.Last.Equal(written) {
		t.Fatalf("the crash log reads %+v", panics)
	}
}

func TestACrashLogAnOlderBuildLeftIsReadFromItsNewestEnd(t *testing.T) {
	dir := t.TempDir()
	sparsefile.Write(t, filepath.Join(dir, "crash.log"), 500<<20, "", "\n"+twoReports)

	want := Panics{Count: 2, Kind: "fatal error", Function: "verqis-service/internal/route.(*Ledger).Record"}
	if panics := ReadPanics(dir); panics.Count != want.Count || panics.Kind != want.Kind ||
		panics.Function != want.Function {
		t.Fatalf("the crash log reads %+v, want %+v", panics, want)
	}
}

func TestEveryStacksDumpIsCountedByItsStamp(t *testing.T) {
	dir := t.TempDir()
	dump := "2026-12-10 08:00:00.000 the tunnel lock stalled\n\ngoroutine 1 [running]:\nmain.main()\n\n" +
		"2026-12-11 09:15:30.250 the route lock stalled\n\ngoroutine 1 [running]:\nmain.main()\n\n"
	if err := os.WriteFile(filepath.Join(dir, "stacks.log"), []byte(dump), 0o600); err != nil {
		t.Fatal(err)
	}

	want := Stacks{Count: 2, Last: time.Date(2026, 12, 11, 9, 15, 30, 250_000_000, time.UTC)}
	if stacks := ReadStacks(dir); stacks != want {
		t.Fatalf("the dumps read %+v, want %+v", stacks, want)
	}
}

func readFixture(t *testing.T, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestASucceededInstallReadsItsVersionActionAndResult(t *testing.T) {
	install, ok := ParseInstall(readFixture(t, "install_ok.log"), time.UTC)

	want := Install{
		Started: time.Date(2026, 12, 10, 12, 7, 11, 0, time.UTC),
		Version: "26.12.801", Action: "Install",
		Result: "0x0", Exit: "0x0", Restart: "None",
	}
	if !ok || install != want {
		t.Fatalf("the log reads %+v, want %+v", install, want)
	}
}

func TestAFailedInstallNamesThePackageAndTheError(t *testing.T) {
	install, ok := ParseInstall(readFixture(t, "install_failed.log"), time.UTC)

	if !ok || install.FailedPackage != "VerqisPackage" || install.Error != "0x80070643" ||
		install.Result != "0x80070643" || install.Exit != "0x80070643" {
		t.Fatalf("the log reads %+v", install)
	}
}

func TestTextThatIsNoBurnLogIsRefused(t *testing.T) {
	if install, ok := ParseInstall("panic: no\n", time.UTC); ok {
		t.Fatalf("plain text reads %+v", install)
	}
}

func TestInstallsComeNewestFirstWithoutThePackageLogs(t *testing.T) {
	dir := t.TempDir()
	ok, failed := readFixture(t, "install_ok.log"), readFixture(t, "install_failed.log")
	for name, content := range map[string]string{
		"Verqis_20261201080000.log":                   ok,
		"Verqis_20261210120711.log":                   failed,
		"Verqis_20261210120711_000_VerqisPackage.log": ok,
		"Verqis_20261210120715.elevated.log":          ok,
		"Verqis_20261105100000.log":                   ok,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	installs := ReadInstalls(dir, 2)

	if len(installs) != 2 || installs[0].FailedPackage != "VerqisPackage" || installs[1].FailedPackage != "" {
		t.Fatalf("the installs read %+v", installs)
	}
}

func TestABurnLogFarPastItsUsualSizeIsReadByItsEnds(t *testing.T) {
	dir := t.TempDir()
	lines := strings.SplitAfter(readFixture(t, "install_ok.log"), "\n")
	plan, outcome := strings.Join(lines[:4], ""), "\n"+strings.Join(lines[4:], "")
	sparsefile.Write(t, filepath.Join(dir, "Verqis_20261210120711.log"), 500<<20, plan, outcome)

	installs := ReadInstalls(dir, 1)

	want, _ := ParseInstall(readFixture(t, "install_ok.log"), time.Local)
	if len(installs) != 1 || installs[0] != want {
		t.Fatalf("the installs read %+v, want %+v", installs, want)
	}
}

func TestPruningKeepsTheNewestRunsWithTheirPackageLogs(t *testing.T) {
	dir := t.TempDir()
	names := []string{
		"Verqis_20261101080000.log", "Verqis_20261101080000_000_VerqisPackage.log",
		"Verqis_20261201080000.log", "Verqis_20261201080000_000_VerqisPackage.log",
		"Verqis_20261210120711.log", "unrelated.txt",
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := PruneInstalls(dir, 2); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, entry := range entries {
		left = append(left, entry.Name())
	}
	want := []string{
		"Verqis_20261201080000.log", "Verqis_20261201080000_000_VerqisPackage.log",
		"Verqis_20261210120711.log", "unrelated.txt",
	}
	if strings.Join(left, " ") != strings.Join(want, " ") {
		t.Fatalf("the directory holds %v, want %v", left, want)
	}
}

func TestAnInstallLogIsNamedAsItIsRead(t *testing.T) {
	name := InstallLogName(time.Date(2026, 12, 12, 1, 2, 3, 0, time.Local))

	if name != "Verqis_20261212010203.log" || !installLogName.MatchString(name) {
		t.Fatalf("the log is named %s", name)
	}
}
