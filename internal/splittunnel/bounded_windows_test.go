package splittunnel

import (
	"errors"
	"testing"
	"time"
)

// hungDriver keeps a list in the kernel until [release], as a driver waiting on the filter engine does.
type hungDriver struct {
	fakeDriver
	release chan struct{}
	reset   chan struct{}
	closed  chan struct{}
}

func newHungDriver() *hungDriver {
	return &hungDriver{
		fakeDriver: fakeDriver{state: StateReady},
		release:    make(chan struct{}),
		reset:      make(chan struct{}, 1),
		closed:     make(chan struct{}, 1),
	}
}

func (d *hungDriver) SetApplications([]string) error {
	<-d.release
	return nil
}

func (d *hungDriver) Reset() error {
	d.reset <- struct{}{}
	return nil
}

func (d *hungDriver) Close() error {
	d.closed <- struct{}{}
	return nil
}

func hungBehindABound(t *testing.T) (*hungDriver, *boundedDriver) {
	t.Helper()
	inner := newHungDriver()
	driver := newBoundedDriver(inner)
	driver.limit = 50 * time.Millisecond
	return inner, driver
}

func heard(t *testing.T, said <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-said:
	case <-time.After(5 * time.Second):
		t.Fatalf("the driver was never %s", what)
	}
}

func TestADriverStuckInTheKernelHoldsNoStop(t *testing.T) {
	inner, driver := hungBehindABound(t)
	t.Cleanup(func() { close(inner.release) })
	manager := &Manager{driver: driver}
	laterClears(manager)

	_, err := manager.configureLocked(Addresses{}, []string{`C:\Windows\notepad.exe`})
	if !errors.Is(err, ErrDriverStuck) {
		t.Fatalf("the policy ended on %v, want the driver named stuck", err)
	}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		manager.Clear()
		manager.Release()
	}()
	heard(t, stopped, "let go of by the stop")
}

func TestAStuckDriverIsResetBeforeItIsUsedAgain(t *testing.T) {
	inner, driver := hungBehindABound(t)
	if err := driver.SetApplications(nil); !errors.Is(err, ErrDriverStuck) {
		t.Fatalf("the hung call ended on %v", err)
	}
	if _, err := driver.State(); !errors.Is(err, ErrDriverStuck) {
		t.Fatalf("a stuck driver was asked again: %v", err)
	}

	close(inner.release)
	heard(t, inner.reset, "reset")

	deadline := time.Now().Add(5 * time.Second)
	for {
		state, err := driver.State()
		if err == nil && state == StateReady {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the driver stayed refused: %s, %v", state, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAStuckDriverIsClosedOnceItAnswers(t *testing.T) {
	inner, driver := hungBehindABound(t)
	_ = driver.SetApplications(nil)

	if err := driver.Close(); !errors.Is(err, ErrDriverStuck) {
		t.Errorf("closing ended on %v", err)
	}
	select {
	case <-inner.closed:
		t.Fatal("the handle was closed under the call still in the kernel")
	default:
	}

	close(inner.release)
	heard(t, inner.closed, "closed")
}
