package update

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// hold opens [path] as the installer or an antivirus might while the service
// starts: until [release] no one else has it but for what [share] allows.
func hold(t *testing.T, path string, share uint32) (release func()) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("the marker could not be held: %v", err)
	}
	return func() { _ = windows.CloseHandle(handle) }
}

// retryMarkers has a held marker tried again every [pause], [tries] times in all.
func retryMarkers(t *testing.T, pause time.Duration, tries int) {
	t.Helper()
	previous := markerRetry
	markerRetry.pause, markerRetry.tries = pause, tries
	t.Cleanup(func() { markerRetry = previous })
}

func TestAMarkerHeldAMomentAsTheServiceStartsIsReadOnceFree(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, markerName)
	if err := os.WriteFile(path, []byte(`{"session":3,"user":"S-1","version":"2026.9.28+1","attempt":"a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	retryMarkers(t, 10*time.Millisecond, 1000)
	release := hold(t, path, 0)
	time.AfterFunc(50*time.Millisecond, release)

	relaunch, ok, err := ReadMarker(directory)
	if err != nil || !ok || relaunch.Session != 3 || relaunch.User != "S-1" || relaunch.Attempt != "a" {
		t.Errorf("the marker held a moment read as %+v %v: %v", relaunch, ok, err)
	}
}

func TestAMarkerThatNeverFreesStaysForTheNextStart(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, markerName)
	if err := os.WriteFile(path, []byte(`{"session":3,"user":"S-1","version":"2026.9.28+1","attempt":"a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	retryMarkers(t, time.Millisecond, 3)
	release := hold(t, path, 0)
	if _, err := os.ReadFile(path); err == nil {
		release()
		t.Skip("this machine reads a file held without sharing")
	}

	_, ok, err := ReadMarker(directory)
	release()
	if ok || err == nil {
		t.Errorf("a marker that never read answered %v with %v", ok, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("a marker that never read was taken away: %v", err)
	}
}

func TestAWindowIsRaisedOnceTheMarkerHeldAfterItsReadingIsFree(t *testing.T) {
	directory, relaunch := freshMarker(t)
	retryMarkers(t, 10*time.Millisecond, 1000)
	release := hold(t, filepath.Join(directory, markerName), 0)
	time.AfterFunc(50*time.Millisecond, release)
	raised := 0

	err := RaiseOwed(directory, relaunch, 10*time.Millisecond, func(Relaunch) (bool, error) {
		raised++
		return true, nil
	})

	if err != nil || raised != 1 {
		t.Errorf("ended with %v after %d windows, want one once the marker was free", err, raised)
	}
	if _, ok, _ := ReadMarker(directory); ok {
		t.Error("the marker outlived the window it promised")
	}
}

func TestAMarkerHeldAsItsWindowStartedIsRemovedOnceFree(t *testing.T) {
	directory, relaunch := freshMarker(t)
	retryMarkers(t, 10*time.Millisecond, 1000)
	release := hold(t, filepath.Join(directory, markerName), windows.FILE_SHARE_READ)
	time.AfterFunc(50*time.Millisecond, release)
	raised := 0

	err := RaiseOwed(directory, relaunch, 10*time.Millisecond, func(Relaunch) (bool, error) {
		raised++
		return true, nil
	})

	if err != nil || raised != 1 {
		t.Errorf("ended with %v after %d windows, want one at once", err, raised)
	}
	if _, ok, _ := ReadMarker(directory); ok {
		t.Error("the marker outlived the window it promised")
	}
}
