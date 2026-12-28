package killswitch

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"verqis-service/internal/flowcond"
)

// The refusal sits on TEST-NET-1, which nothing answers, and goes with the
// test's dynamic session. A refused connect fails at once, any other times out.
func TestWindowsRefusesTheHeldFlowsAlone(t *testing.T) {
	var refusals RefusalGuard
	err := refusals.Start(Refusals{Held: []flowcond.Refusal{{
		Prefix: netip.MustParsePrefix("192.0.2.0/24"),
		When:   flowcond.Condition{Protocol: flowcond.TCP, Ports: "443,6881-6889"},
	}}}, always)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip(elevationSkip)
	}
	if err != nil {
		t.Fatalf("the engine refused the held refusal: %v", err)
	}
	defer refusals.Release()

	for _, port := range []int{443, 6881, 6885, 6889} {
		if !refusedAt(t, port) {
			t.Errorf("a connection to the held port %d was not refused", port)
		}
	}
	for _, port := range []int{444, 6890} {
		if refusedAt(t, port) {
			t.Errorf("a connection to port %d, which no condition holds, was refused", port)
		}
	}
}

// A refused datagram may leave send without an error, so the receiver on loopback tells.
func TestWindowsDropsTheHeldDatagramsAlone(t *testing.T) {
	held, open := listenUDP(t), listenUDP(t)
	var refusals RefusalGuard
	err := refusals.Start(Refusals{Held: []flowcond.Refusal{{
		Prefix: netip.MustParsePrefix("127.0.0.1/32"),
		When:   flowcond.Condition{Protocol: flowcond.UDP, Ports: strconv.Itoa(held.LocalAddr().(*net.UDPAddr).Port)},
	}}}, always)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip(elevationSkip)
	}
	if err != nil {
		t.Fatalf("the engine refused the held refusal: %v", err)
	}
	defer refusals.Release()

	if heard(t, held) {
		t.Error("a datagram to the held port arrived")
	}
	if !heard(t, open) {
		t.Error("a datagram to a port no condition holds did not arrive")
	}
}

func listenUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func heard(t *testing.T, listener *net.UDPConn) bool {
	t.Helper()
	sender, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		return false
	}
	defer sender.Close()
	_, _ = sender.Write([]byte("x"))
	_ = listener.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, _, err = listener.ReadFromUDP(make([]byte, 16))
	return err == nil
}

func refusedAt(t *testing.T, port int) bool {
	t.Helper()
	connection, err := net.DialTimeout("tcp4", net.JoinHostPort("192.0.2.1", strconv.Itoa(port)), 300*time.Millisecond)
	if err == nil {
		connection.Close()
		return false
	}
	return errors.Is(err, windows.WSAEACCES)
}

func always() bool { return true }
