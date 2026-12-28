//go:build windows || linux

package porthold

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func listenOn(t *testing.T, network, address string) uint16 {
	t.Helper()
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Skipf("no %s listener here: %v", network, err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("the listener is at %v", listener.Addr())
	}
	return uint16(addr.Port)
}

func ownImage(t *testing.T) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Base(executable)
}

func TestAPortThisProcessListensOnNamesThisProcess(t *testing.T) {
	port := listenOn(t, "tcp4", "127.0.0.1:0")

	holder, found := Of(port)

	if !found || holder.PID != os.Getpid() || !strings.EqualFold(holder.Name, ownImage(t)) {
		t.Fatalf("port %d is held by %+v, found %v, want %d %s", port, holder, found, os.Getpid(), ownImage(t))
	}
}

func TestAnIPv6ListenerIsFoundToo(t *testing.T) {
	port := listenOn(t, "tcp6", "[::1]:0")

	holder, found := Of(port)

	if !found || holder.PID != os.Getpid() {
		t.Fatalf("port %d is held by %+v, found %v", port, holder, found)
	}
}

func TestAClosedPortHasNoHolder(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no listener here: %v", err)
	}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("the listener is at %v", listener.Addr())
	}
	_ = listener.Close()

	if holder, found := Of(uint16(addr.Port)); found {
		t.Fatalf("a closed port is held by %+v", holder)
	}
}

func TestPortZeroIsNeverAsked(t *testing.T) {
	if holder, found := Of(0); found {
		t.Fatalf("port 0 is held by %+v", holder)
	}
}
