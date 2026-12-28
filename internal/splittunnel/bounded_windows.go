package splittunnel

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"verqis-service/internal/logging"
)

// driverLimit is well past any answer of a working driver and inside what the client gives a stop.
const driverLimit = 15 * time.Second

var ErrDriverStuck = errors.New("the split tunnel driver does not answer")

// boundedDriver gives up on a call the kernel does not return from, which would otherwise hold
// the manager's lock and with it every stop. Calls are refused until the driver answers again.
type boundedDriver struct {
	inner driverControl
	limit time.Duration

	mutex   sync.Mutex
	stuck   bool
	closing bool
}

func newBoundedDriver(inner driverControl) *boundedDriver {
	return &boundedDriver{inner: inner, limit: driverLimit}
}

func (d *boundedDriver) State() (State, error) {
	return bounded(d, "asking its state", d.inner.State)
}

func (d *boundedDriver) Reset() error {
	return d.within("a reset", d.inner.Reset)
}

func (d *boundedDriver) initialize() error {
	return d.within("initializing", d.inner.initialize)
}

func (d *boundedDriver) RegisterProcesses(processes []Process) error {
	return d.within("taking the process tree", func() error { return d.inner.RegisterProcesses(processes) })
}

func (d *boundedDriver) RegisterAddresses(addresses Addresses) error {
	return d.within("taking the addresses", func() error { return d.inner.RegisterAddresses(addresses) })
}

func (d *boundedDriver) SetApplications(devicePaths []string) error {
	return d.within("taking the applications", func() error { return d.inner.SetApplications(devicePaths) })
}

func (d *boundedDriver) ClearConfiguration() error {
	return d.within("clearing the configuration", d.inner.ClearConfiguration)
}

func (d *boundedDriver) SplitsProcess(id uint32) (bool, error) {
	return bounded(d, "asking about a process", func() (bool, error) { return d.inner.SplitsProcess(id) })
}

// Close leaves the handle of a stuck driver to [boundedDriver.await]: closing it waits for the same call.
func (d *boundedDriver) Close() error {
	d.mutex.Lock()
	d.closing = true
	stuck := d.stuck
	d.mutex.Unlock()
	if stuck {
		return ErrDriverStuck
	}
	return d.within("closing", d.inner.Close)
}

func (d *boundedDriver) within(doing string, call func() error) error {
	_, err := bounded(d, doing, func() (struct{}, error) { return struct{}{}, call() })
	return err
}

func bounded[T any](d *boundedDriver, doing string, call func() (T, error)) (T, error) {
	var none T
	d.mutex.Lock()
	stuck := d.stuck
	d.mutex.Unlock()
	if stuck {
		return none, ErrDriverStuck
	}

	type answer struct {
		value T
		err   error
	}
	answers := make(chan answer, 1)
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		value, err := call()
		answers <- answer{value, err}
	}()

	timer := time.NewTimer(d.limit)
	defer timer.Stop()
	select {
	case given := <-answers:
		return given.value, given.err
	case <-timer.C:
	}

	d.mutex.Lock()
	d.stuck = true
	d.mutex.Unlock()
	logging.WriteStacks(logging.SplitDriverStuck,
		fmt.Sprintf("split tunnel: the driver has not returned from %s in %s", doing, d.limit))
	go d.await(returned)
	return none, ErrDriverStuck
}

// await takes the driver back once the abandoned call returns. What that call put in belongs to
// no session by then, so the driver is reset before anyone may use it.
func (d *boundedDriver) await(returned <-chan struct{}) {
	defer logging.Recover("waiting for the split tunnel driver")
	<-returned
	if err := d.inner.Reset(); err != nil {
		logging.Printf("split tunnel: the driver answers again, and its late policy stayed: %v", err)
	} else {
		logging.Printf("split tunnel: the driver answers again and is reset")
	}

	d.mutex.Lock()
	d.stuck = false
	closing := d.closing
	d.mutex.Unlock()
	if closing {
		_ = d.inner.Close()
	}
}
