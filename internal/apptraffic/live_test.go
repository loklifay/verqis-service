//go:build windows || linux

package apptraffic

import (
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// delivered outlasts the trace's buffer delay, or two polls of the usage map.
const delivered = 4 * time.Second

func ownProgram(t *testing.T, monitor *Monitor) (Program, bool) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	reading, err := monitor.Read()
	if err != nil {
		t.Fatal(err)
	}
	for _, program := range reading.Programs {
		if strings.EqualFold(program.Path, executable) {
			return program, true
		}
	}
	return Program{}, false
}

func startedMonitor(t *testing.T) *Monitor {
	t.Helper()
	monitor := NewMonitor(func(string) bool { return false })
	t.Cleanup(monitor.Close)
	if _, err := monitor.Read(); err != nil {
		t.Fatal(err)
	}
	return monitor
}

// The live tests open their sockets before the trace: a container's process ids
// are not the kernel's, and only the owners read from /proc match there.
func TestLiveTraceCountsThisProcess(t *testing.T) {
	live(t)
	connection, err := net.Dial("tcp4", "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	monitor := startedMonitor(t)

	if _, err := io.WriteString(connection, "HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, connection); err != nil {
		t.Fatal(err)
	}
	time.Sleep(delivered)

	program, found := ownProgram(t, monitor)
	if !found || program.Received == 0 || program.Sent == 0 {
		t.Fatalf("counted %+v, found %v", program, found)
	}
	t.Logf("counted %+v", program)
	if monitor.source.losses == nil {
		return
	}
	losses, err := monitor.source.losses()
	if err != nil {
		t.Fatalf("the losses were not read: %v", err)
	}
	t.Logf("lost %+v", losses)
}

const (
	loopbackChild = "VERQIS_LOOPBACK_CHILD"
	childReady    = "ready\n"
)

// TestLoopbackChild is the other program of the test below, not a test itself.
func TestLoopbackChild(t *testing.T) {
	network := os.Getenv(loopbackChild)
	if network == "" {
		t.Skip("run by TestLiveTraceCountsLoopbackOnlyThroughThisProcess")
	}
	send := loopbackPair(t, network)
	// The pipes tell when the sockets are open and when the trace is.
	_, _ = os.Stdout.WriteString(childReady)
	_, _ = io.ReadFull(os.Stdin, make([]byte, 1))
	send(4 << 20)
	_, _ = os.Stdout.WriteString(childReady)
	// Alive until it is counted: Linux names a process at the next poll.
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestLiveTraceCountsLoopbackOnlyThroughThisProcess(t *testing.T) {
	live(t)
	for _, network := range []string{"tcp4", "tcp6", "udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			if strings.HasSuffix(network, "6") {
				listener, err := net.Listen("tcp6", "[::1]:0")
				if err != nil {
					t.Skipf("no IPv6 loopback here: %v", err)
				}
				listener.Close()
			}
			// Opened first: the ports of this process are read once a second.
			send := loopbackPair(t, network)
			sendOther := otherProgram(t, network)
			monitor := startedMonitor(t)
			sendOther()
			const through = 256 << 10
			send(through)
			time.Sleep(delivered)

			program, _ := ownProgram(t, monitor)
			for _, moved := range []uint64{program.Received, program.Sent} {
				if moved < through || moved > 2*through {
					t.Fatalf("counted %+v for %d bytes through this process", program, through)
				}
			}
			t.Logf("counted %+v", program)
		})
	}
}

// otherProgram starts this binary with a loopback pair of its own and answers
// how to have it send. It lives until the test ends.
func otherProgram(t *testing.T, network string) (send func()) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(executable, "-test.run=^TestLoopbackChild$")
	child.Env = append(os.Environ(), loopbackChild+"="+network)
	orders, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	said, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = orders.Close()
		output, _ := io.ReadAll(said)
		if err := child.Wait(); err != nil {
			t.Errorf("the other program failed: %v\n%s", err, output)
		}
	})
	ready := func() {
		t.Helper()
		answer := make([]byte, len(childReady))
		if _, err := io.ReadFull(said, answer); err != nil || string(answer) != childReady {
			t.Fatalf("the other program said %q: %v", answer, err)
		}
	}
	ready()
	return func() {
		t.Helper()
		if _, err := orders.Write([]byte{'\n'}); err != nil {
			t.Fatal(err)
		}
		ready()
	}
}

// loopbackPair answers how to send bytes between two sockets of this process,
// open until the test ends.
func loopbackPair(t *testing.T, network string) (send func(bytes int)) {
	t.Helper()
	address := "127.0.0.1:0"
	if strings.HasSuffix(network, "6") {
		address = "[::1]:0"
	}
	if strings.HasPrefix(network, "udp") {
		return datagramPair(t, network, address)
	}
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	sender, err := net.Dial(network, listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })
	receiver, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })
	return func(bytes int) {
		t.Helper()
		go func() { _, _ = sender.Write(make([]byte, bytes)) }()
		if _, err := io.ReadFull(receiver, make([]byte, bytes)); err != nil {
			t.Fatal(err)
		}
	}
}

// datagramPair leaves both sockets unconnected, as a resolver's are.
func datagramPair(t *testing.T, network, address string) (send func(bytes int)) {
	t.Helper()
	receiver, err := net.ListenPacket(network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })
	sender, err := net.ListenPacket(network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })
	return func(bytes int) {
		t.Helper()
		datagram := make([]byte, 1024)
		for range bytes / len(datagram) {
			if _, err := sender.WriteTo(datagram, receiver.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			_ = receiver.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, _, err := receiver.ReadFrom(datagram); err != nil {
				t.Fatal(err)
			}
		}
	}
}
