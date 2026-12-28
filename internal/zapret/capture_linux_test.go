package zapret

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
)

// staged lays [capture] on a dummy interface holding 198.18.0.1/24 in the
// container's namespace, with [take] in place of the queue.
func staged(t *testing.T, capture Capture, take func() []expr.Any) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "verqisdpi0"}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Skipf("no interface to stage on: %v", err)
	}
	t.Cleanup(func() {
		_ = SweepCapture()
		_ = netlink.LinkDel(link)
	})
	address, _ := netlink.ParseAddr("198.18.0.1/24")
	if err := netlink.AddrAdd(link, address); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	capture.Interfaces = []uint32{uint32(link.Attrs().Index)}
	if err := layTaking(capture, take); err != nil {
		t.Skipf("no nftables here: %v", err)
	}
}

// dropping stands in for a queue no one reads: a datagram the capture takes
// fails to leave with EPERM at once.
func dropping() []expr.Any { return []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}} }

// counting lets the datagram go, so conntrack confirms its connection.
func counting() []expr.Any { return []expr.Any{&expr.Counter{}} }

// taken answers whether the capture took a datagram of [payload] to [port].
func taken(t *testing.T, destination string, port int, payload []byte) bool {
	t.Helper()
	connection, err := net.Dial("udp", net.JoinHostPort(destination, strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_, err = connection.Write(payload)
	if errors.Is(err, syscall.EPERM) {
		return true
	}
	if err != nil {
		t.Fatal(err)
	}
	return false
}

func stunRequest() []byte {
	message := make([]byte, 20)
	binary.BigEndian.PutUint16(message[0:], 0x0001)
	binary.BigEndian.PutUint32(message[4:], 0x2112A442)
	return message
}

func discordDiscovery() []byte {
	message := make([]byte, 74)
	binary.BigEndian.PutUint32(message[0:], 0x00010046)
	return message
}

func quicInitial(version uint32, first byte) []byte {
	packet := make([]byte, 1200)
	packet[0] = first
	binary.BigEndian.PutUint32(packet[1:], version)
	return packet
}

func TestTheStandardPortsAreTakenAndOthersAreNot(t *testing.T) {
	staged(t, Capture{UDPPorts: []string{"443", "9000-9010"}}, dropping)

	for port, want := range map[int]bool{443: true, 9000: true, 9010: true, 9011: false, 53: false} {
		if got := taken(t, "198.18.0.2", port, []byte("x")); got != want {
			t.Errorf("a datagram to %d taken: %v, want %v", port, got, want)
		}
	}
}

func TestTheServerOfTheSessionIsNeverTaken(t *testing.T) {
	staged(t, Capture{UDPPorts: []string{"443"}, Exclude: []netip.Addr{netip.MustParseAddr("::ffff:198.18.0.2")}}, dropping)

	if taken(t, "198.18.0.2", 443, []byte("x")) {
		t.Error("the server's own datagram was taken")
	}
	if !taken(t, "198.18.0.3", 443, []byte("x")) {
		t.Error("another address was not taken: the test proves nothing")
	}
}

func TestAProbeTakesOnlyTheAddressesItAimsAt(t *testing.T) {
	staged(t, Capture{UDPPorts: []string{"443"}, Only: []netip.Addr{
		netip.MustParseAddr("198.18.0.7"),
		netip.MustParseAddr("2001:db8::7"),
	}}, dropping)

	if !taken(t, "198.18.0.7", 443, []byte("x")) {
		t.Error("the aimed address was not taken")
	}
	if taken(t, "198.18.0.8", 443, []byte("x")) {
		t.Error("an address the probe does not aim at was taken")
	}
}

func TestAConnectionIsTakenOnlyForItsFirstPackets(t *testing.T) {
	staged(t, Capture{UDPPorts: []string{"443"}}, counting)

	connection, err := net.Dial("udp", "198.18.0.2:443")
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	for range capturedPackets + 5 {
		if _, err := connection.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if taken := takenCount(t, "queued"); taken != capturedPackets {
		t.Errorf("%d packets taken, want the first %d", taken, capturedPackets)
	}
}

func takenCount(t *testing.T, chain string) uint64 {
	t.Helper()
	connection, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	rules, err := connection.GetRules(captureOf(), &nftables.Chain{Name: chain, Table: captureOf()})
	if err != nil {
		t.Fatal(err)
	}
	var total uint64
	for _, rule := range rules {
		for _, expression := range rule.Exprs {
			if counter, ok := expression.(*expr.Counter); ok {
				total += counter.Packets
			}
		}
	}
	return total
}

func TestOnlyTheAnswerOpeningAConnectionIsTakenAndNeverTheSessionsServers(t *testing.T) {
	near, segments := farServer(t)
	lay := func(capture Capture) {
		t.Helper()
		capture.Interfaces = []uint32{near}
		if err := layTaking(capture, counting); err != nil {
			t.Skipf("no nftables here: %v", err)
		}
	}
	t.Cleanup(func() { _ = SweepCapture() })

	lay(Capture{TCPPorts: []string{"443"}, Exclude: []netip.Addr{netip.MustParseAddr("198.18.1.1")}})
	segments("example.com")
	if taken := takenCount(t, "answered"); taken != 0 {
		t.Errorf("%d answers of the session's server taken", taken)
	}

	lay(Capture{TCPPorts: []string{"443"}})
	segments("example.com")
	if taken := takenCount(t, "answered"); taken != 1 {
		t.Errorf("%d answers taken, want the SYN-ACK alone", taken)
	}

	lay(Capture{TCPPorts: []string{"8443"}})
	segments("example.com")
	if taken := takenCount(t, "answered"); taken != 0 {
		t.Errorf("%d answers from a port nobody asked for taken", taken)
	}
}

func TestVoiceAndQUICAreTakenByTheirShapeOnAnyPort(t *testing.T) {
	staged(t, Capture{Content: []string{"stun", "discord", "quic"}}, dropping)

	for name, test := range map[string]struct {
		port    int
		payload []byte
		want    bool
	}{
		"a STUN request":                    {3478, stunRequest(), true},
		"a datagram of another shape":       {3478, make([]byte, 20), false},
		"Discord's IP discovery":            {50010, discordDiscovery(), true},
		"Discord's shape outside its ports": {40000, discordDiscovery(), false},
		"a QUIC v1 Initial":                 {8443, quicInitial(1, 0xC3), true},
		"a QUIC v2 Initial":                 {8443, quicInitial(0x6B3343CF, 0xD3), true},
		"a QUIC v1 short header":            {8443, quicInitial(1, 0x43), false},
	} {
		if got := taken(t, "198.18.0.2", test.port, test.payload); got != test.want {
			t.Errorf("%s taken: %v, want %v", name, got, test.want)
		}
	}
}

func TestTheFirstPacketsAreCounted(t *testing.T) {
	staged(t, Capture{UDPPorts: []string{"443"}}, counting)

	accounting, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_acct")
	if err != nil {
		t.Skipf("no conntrack here: %v", err)
	}
	if string(accounting) != "1\n" {
		t.Errorf("conntrack counts no packets (%q): every packet would be taken", accounting)
	}
}
