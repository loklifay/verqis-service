package killswitch

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// leaves answers whether a datagram to [group] left by the interface [index].
// A dropped one fails with EPERM at once.
func leaves(t *testing.T, index int, group string) bool {
	t.Helper()
	connection, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	raw, err := connection.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var pinned error
	if err := raw.Control(func(descriptor uintptr) {
		pinned = unix.SetsockoptIPMreqn(int(descriptor), unix.IPPROTO_IP, unix.IP_MULTICAST_IF,
			&unix.IPMreqn{Ifindex: int32(index)})
	}); err != nil || pinned != nil {
		t.Fatalf("the socket was not pinned: %v %v", err, pinned)
	}
	_, err = connection.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort(group))
	if errors.Is(err, syscall.EPERM) {
		return false
	}
	if err != nil {
		t.Fatalf("sending failed for another reason: %v", err)
	}
	return true
}

func TestDiscoveryIsDroppedOnTheTunnelAndNothingElse(t *testing.T) {
	stage(t)
	link, err := netlink.LinkByName("verqiskill0")
	if err != nil {
		t.Fatal(err)
	}
	index := link.Attrs().Index

	var guard DiscoveryGuard
	guard.Sweep()
	if err := guard.Start(uint64(index)); err != nil {
		t.Fatal(err)
	}
	if leaves(t, index, "224.0.0.251:5353") {
		t.Error("mDNS left by the tunnel")
	}
	if leaves(t, index, "239.255.255.250:1900") {
		t.Error("SSDP left by the tunnel")
	}
	if !leaves(t, index, "239.1.2.3:5000") {
		t.Error("a group no discovery uses was dropped")
	}
	if !send(t, false) {
		t.Error("unicast on the tunnel was dropped")
	}

	guard.Release()
	if !leaves(t, index, "224.0.0.251:5353") {
		t.Error("mDNS stayed dropped after the release")
	}
}
