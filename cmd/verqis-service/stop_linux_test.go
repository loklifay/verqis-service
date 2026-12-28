package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const servedInChild = "VERQIS_TEST_SERVE"

func TestAStopIsHeardWhileTheSystemBusDoesNotAnswer(t *testing.T) {
	if os.Getenv(servedInChild) != "" {
		if err := runService(); err != nil {
			t.Fatal(err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	bus, err := net.Listen("unix", filepath.Join(t.TempDir(), "bus"))
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	asked := make(chan struct{}, 1)
	go func() {
		for {
			connection, err := bus.Accept()
			if err != nil {
				return
			}
			defer connection.Close()
			select {
			case asked <- struct{}{}:
			default:
			}
		}
	}()

	service := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	service.Env = append(os.Environ(), servedInChild+"=1", "DBUS_SYSTEM_BUS_ADDRESS=unix:path="+bus.Addr().String())
	service.Stderr = os.Stderr
	if err := service.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- service.Wait() }()
	defer service.Process.Kill()
	select {
	case <-asked:
	case err := <-ended:
		t.Fatalf("the service ended before it asked the bus: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the service did not ask the bus")
	}

	if err := service.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		if err != nil {
			t.Fatalf("the service did not take itself down: %v", err)
		}
	case <-time.After(shutdownGrace + resetGrace):
		t.Fatal("the service did not end")
	}
}
