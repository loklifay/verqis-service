package splittunnel

import (
	"errors"
	"path/filepath"
	"testing"
)

type fakeImage struct {
	path string
	sets int
	// refusals fail as many writes, as a busy SCM does.
	refusals int
}

func (f *fakeImage) imagePath() (string, error) { return f.path, nil }

func (f *fakeImage) setImagePath(path string) error {
	if f.refusals > 0 {
		f.refusals--
		return errors.New("the SCM database is locked")
	}
	f.path = path
	f.sets++
	return nil
}

// The MSI lays the driver beside the service in the parent of the directory
// the button's install used, and deletes that one once it is done.
func TestTheDriverMovesWithTheServiceTheMsiTookOverFromTheButton(t *testing.T) {
	button := filepath.Join(`C:\Program Files`, "Verqis", "Service", FileName)
	packaged := filepath.Join(`C:\Program Files`, "Verqis", FileName)
	image := &fakeImage{path: `\??\` + button}

	if err := pointAt(image, packaged); err != nil {
		t.Fatal(err)
	}

	if image.path != packaged {
		t.Errorf("the driver is loaded from %s", image.path)
	}
}

func TestADriverAlreadyBesideTheServiceIsLeftAsItIs(t *testing.T) {
	packaged := filepath.Join(`C:\Program Files`, "Verqis", FileName)
	image := &fakeImage{path: `\??\C:\PROGRAM FILES\Verqis\` + FileName}

	if err := pointAt(image, packaged); err != nil {
		t.Fatal(err)
	}

	if image.sets != 0 {
		t.Errorf("the registration was written %d times", image.sets)
	}
}

func TestTheDriverIsNotStartedFromWhereTheRegistrationStillPoints(t *testing.T) {
	button := filepath.Join(`C:\Program Files`, "Verqis", "Service", FileName)
	directory := filepath.Join(`C:\Program Files`, "Verqis")
	image := &fakeImage{path: `\??\` + button, refusals: 1}
	point := func(directory string) error { return pointAt(image, filepath.Join(directory, FileName)) }
	var startedFrom []string
	start := func() error {
		startedFrom = append(startedFrom, image.path)
		return nil
	}

	if err := startBeside(directory, point, start); err == nil {
		t.Error("a driver still registered elsewhere was started")
	}
	if err := startBeside(directory, point, start); err != nil {
		t.Fatal(err)
	}

	if want := filepath.Join(directory, FileName); len(startedFrom) != 1 || startedFrom[0] != want {
		t.Errorf("the driver was started from %v, want once from %s", startedFrom, want)
	}
}

func TestARegistrationThatCouldNotBeReadIsStartedAsItIs(t *testing.T) {
	started := false

	err := startBeside(`C:\Program Files\Verqis`,
		func(string) error { return errors.New("access denied") },
		func() error { started = true; return nil })

	if err != nil || !started {
		t.Errorf("the start was %v, started %v", err, started)
	}
}
