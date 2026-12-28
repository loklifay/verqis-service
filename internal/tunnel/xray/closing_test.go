package xray

import (
	"errors"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/link/channel"

	"verqis-service/internal/route"
	"verqis-service/internal/within"
)

// hungDevice keeps its close in the kernel until [release], as a Wintun driver that does not answer.
type hungDevice struct {
	*channel.Endpoint
	release chan struct{}
}

func newHungDevice() *hungDevice {
	return &hungDevice{Endpoint: channel.New(1, 1400, ""), release: make(chan struct{})}
}

func (d *hungDevice) Name() string { return AdapterName }

func (d *hungDevice) Type() string { return "tun" }

func (d *hungDevice) Close() {
	<-d.release
	d.Endpoint.Close()
}

type closedHop struct{ closed int }

func (*closedHop) Rebind(route.Physical) error { return nil }

func (h *closedHop) Close() { h.closed++ }

func shortCloses(t *testing.T) {
	t.Helper()
	whole := adapterCloses.limit
	adapterCloses.limit = 50 * time.Millisecond
	t.Cleanup(func() { adapterCloses.limit = whole })
}

func TestAnAdapterStuckInTheKernelHoldsNoStop(t *testing.T) {
	shortCloses(t)
	device, hop := newHungDevice(), &closedHop{}
	session := &Session{stack: &userspaceStack{device: device}, hop: hop}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		session.Close()
	}()
	within.Receive(t, stopped, "the end of the stop")
	if hop.closed != 1 {
		t.Errorf("the first hop was closed %d times behind the stuck adapter, want once", hop.closed)
	}

	// A proxy that does not parse, so a stack let through still opens no adapter here.
	if _, err := startStack(AdapterName, 1400, "://", false); !errors.Is(err, errAdapterStuck) {
		t.Errorf("a stack over the stuck adapter ended on %v, want it refused", err)
	}

	close(device.release)
	deadline := time.Now().Add(within.Bound)
	for adapterCloses.stuck.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the adapter stayed refused after it had closed")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAPanicOfACloseEndsTheCloseAndNotTheProcess(t *testing.T) {
	if !adapterCloses.within("closing the adapter", func() { panic("the device is gone") }) {
		t.Error("a close that panicked was taken for one still in the kernel")
	}
}
