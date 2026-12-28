package splittunnel

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"verqis-service/internal/jsonstore"
)

// fakeServices holds the services of a machine and what was asked of them, in order.
type fakeServices struct {
	states     map[string]svc.State
	startTypes map[string]uint32
	asked      []string
	held       bool
	stays      string
}

func machineWithOriginal() *fakeServices {
	return &fakeServices{
		states: map[string]svc.State{
			originalServiceName:       svc.Running,
			originalDriverServiceName: svc.Running,
		},
		startTypes: map[string]uint32{originalServiceName: mgr.StartAutomatic},
	}
}

func (f *fakeServices) state(name string) (svc.State, bool, error) {
	state, registered := f.states[name]
	return state, registered, nil
}

func (f *fakeServices) stop(name string) error {
	f.asked = append(f.asked, "stop "+name)
	if name == f.stays {
		return errors.New("it did not stop")
	}
	f.states[name] = svc.Stopped
	return nil
}

func (f *fakeServices) start(name string) error {
	f.asked = append(f.asked, "start "+name)
	if name == f.stays {
		return errors.New("it did not start")
	}
	f.states[name] = svc.Running
	return nil
}

func (f *fakeServices) startType(name string) (uint32, error) { return f.startTypes[name], nil }

func (f *fakeServices) setStartType(name string, startType uint32) error {
	f.startTypes[name] = startType
	return nil
}

func (f *fakeServices) deviceHeld() bool { return f.held }

func recordPath(t *testing.T) string { return filepath.Join(t.TempDir(), "original-service.json") }

func recorded(t *testing.T, path string) originalRecord {
	t.Helper()
	record, err := jsonstore.Read[originalRecord](path)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestTheOriginalsServiceStopsBeforeItsDriver(t *testing.T) {
	machine := machineWithOriginal()

	if err := takeFrom(machine, recordPath(t), false); err != nil {
		t.Fatal(err)
	}

	want := []string{"stop " + originalServiceName, "stop " + originalDriverServiceName}
	if !slices.Equal(machine.asked, want) {
		t.Errorf("asked %v, want %v", machine.asked, want)
	}
	if machine.startTypes[originalServiceName] != mgr.StartAutomatic {
		t.Error("the original no longer starts with Windows, which nobody asked for")
	}
}

func TestTheDriverIsNotUnloadedFromUnderAnyoneHoldingIt(t *testing.T) {
	stays := machineWithOriginal()
	stays.stays = originalServiceName
	held := machineWithOriginal()
	held.held = true

	for name, machine := range map[string]*fakeServices{"a service that stays": stays, "an open device": held} {
		if err := takeFrom(machine, recordPath(t), true); err == nil {
			t.Errorf("%s: the driver was taken", name)
		}
		if slices.Contains(machine.asked, "stop "+originalDriverServiceName) {
			t.Errorf("%s: the driver was stopped under it", name)
		}
	}
	if stays.startTypes[originalServiceName] != mgr.StartAutomatic {
		t.Error("a service that did not stop lost its start with Windows")
	}
}

func TestTheOriginalComesBackAsItWas(t *testing.T) {
	machine := machineWithOriginal()
	path := recordPath(t)
	if err := takeFrom(machine, path, true); err != nil {
		t.Fatal(err)
	}
	if machine.startTypes[originalServiceName] != mgr.StartManual {
		t.Fatal("the original still starts with Windows")
	}
	// Started by hand and taken again, the first start type is the one to return.
	machine.states[originalServiceName] = svc.Running
	if err := takeFrom(machine, path, true); err != nil {
		t.Fatal(err)
	}
	machine.states[ServiceName] = svc.Running
	machine.asked = nil

	if err := giveBack(machine, path, recorded(t, path)); err != nil {
		t.Fatal(err)
	}

	want := []string{"stop " + ServiceName, "start " + originalServiceName}
	if !slices.Equal(machine.asked, want) {
		t.Errorf("asked %v, want %v", machine.asked, want)
	}
	if machine.startTypes[originalServiceName] != mgr.StartAutomatic {
		t.Error("the original does not start with Windows again")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the record stayed after the return: %v", err)
	}
}

func TestAReturnThatFailedCanBeTriedAgain(t *testing.T) {
	machine := machineWithOriginal()
	path := recordPath(t)
	if err := takeFrom(machine, path, true); err != nil {
		t.Fatal(err)
	}
	machine.stays = originalServiceName

	if err := giveBack(machine, path, recorded(t, path)); err == nil {
		t.Fatal("a service that did not start was taken for returned")
	}

	if _, err := os.Stat(path); err != nil {
		t.Errorf("nothing is left to return by: %v", err)
	}
}

func TestADriverIsOursOnlyWhileOurServiceHasItLoaded(t *testing.T) {
	for _, test := range []struct {
		ours, originals svc.State
		want            Reason
	}{
		{svc.Running, svc.Stopped, ReasonNone},
		{svc.StartPending, svc.Stopped, ReasonNone},
		{svc.Stopped, svc.Running, ReasonOriginalDriver},
		{svc.Stopped, svc.Stopped, ReasonForeign},
	} {
		if got := loadedBy(test.ours, test.originals); got != test.want {
			t.Errorf("ours %d and the original's %d: %q, want %q", test.ours, test.originals, got, test.want)
		}
	}
}

func TestTheDriverIsNotGivenBackFromUnderAPolicy(t *testing.T) {
	for name, manager := range map[string]*Manager{
		"a session":       {session: true},
		"the kill switch": {standby: []string{`C:\app.exe`}},
		"a stuck clear":   {driver: &fakeDriver{state: StateRunning}, applied: true},
	} {
		if err := manager.letGo(); !errors.Is(err, ErrInUse) {
			t.Errorf("%s: let go of the driver: %v", name, err)
		}
	}
	idle := &Manager{driver: &fakeDriver{state: StateReady}}
	if err := idle.letGo(); err != nil || idle.driver != nil {
		t.Errorf("an idle driver was kept: %v", err)
	}
}
