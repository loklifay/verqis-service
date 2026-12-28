//go:build windows || linux

package apptraffic

import (
	"net"
	"testing"
)

func portOf(t *testing.T, address net.Addr) uint16 {
	t.Helper()
	switch address := address.(type) {
	case *net.TCPAddr:
		return uint16(address.Port)
	case *net.UDPAddr:
		return uint16(address.Port)
	}
	t.Fatalf("no port in %v", address)
	return 0
}

func TestThePortsThisProcessAnswersOnAreItsOwn(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dialed, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer dialed.Close()
	packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packets.Close()

	ports, err := ownPorts()
	if err != nil {
		t.Fatal(err)
	}

	if _, own := ports[entranceOf(t, listener.Addr())]; !own {
		t.Errorf("the TCP listener %v is not among %v", listener.Addr(), ports)
	}
	if _, own := ports[entranceOf(t, packets.LocalAddr())]; !own {
		t.Errorf("the UDP socket %v is not among %v", packets.LocalAddr(), ports)
	}
	if _, own := ports[entranceOf(t, dialed.LocalAddr())]; own {
		t.Errorf("the dialled connection %v was taken for an entrance", dialed.LocalAddr())
	}
}

func TestAClosedPortIsNoLongerItsOwn(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := entranceOf(t, listener.Addr())
	_ = listener.Close()

	ports, err := ownPorts()
	if err != nil {
		t.Fatal(err)
	}
	if _, own := ports[port]; own {
		t.Fatalf("closed port %v is among %v", port, ports)
	}
}
