//go:build windows || linux

package tcptable

import (
	"net"
	"net/netip"
	"testing"
)

func connect(t *testing.T, network, address string) {
	t.Helper()
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Skipf("no %s listener here: %v", network, err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, err := listener.Accept()
		if err == nil {
			accepted <- connection
		}
		close(accepted)
	}()
	dialed, err := net.Dial(network, listener.Addr().String())
	if err != nil {
		t.Fatalf("dialling %v: %v", listener.Addr(), err)
	}
	t.Cleanup(func() { _ = dialed.Close() })
	if connection, ok := <-accepted; ok {
		t.Cleanup(func() { _ = connection.Close() })
	}
}

func TestAnOpenConnectionNamesItsPeer(t *testing.T) {
	connect(t, "tcp4", "127.0.0.1:0")

	found, err := Peers()
	if err != nil {
		t.Fatalf("Peers: %v", err)
	}
	if _, ok := found[netip.MustParseAddr("127.0.0.1")]; !ok {
		t.Fatalf("127.0.0.1 is missing from %v", found)
	}
}

func TestAnIPv6ConnectionNamesItsPeer(t *testing.T) {
	connect(t, "tcp6", "[::1]:0")

	found, err := Peers()
	if err != nil {
		t.Fatalf("Peers: %v", err)
	}
	if _, ok := found[netip.MustParseAddr("::1")]; !ok {
		t.Fatalf("::1 is missing from %v", found)
	}
}

func TestAListenerAloneNamesNoPeer(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Skipf("no listener on 127.0.0.2 here: %v", err)
	}
	defer listener.Close()

	found, err := Peers()
	if err != nil {
		t.Fatalf("Peers: %v", err)
	}
	if _, ok := found[netip.MustParseAddr("127.0.0.2")]; ok {
		t.Fatalf("a listener on 127.0.0.2 reads as a peer")
	}
}
