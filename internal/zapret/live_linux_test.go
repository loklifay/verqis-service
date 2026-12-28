package zapret

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// The real nfqws2 over a veth: a server in a namespace of its own counts the
// segments the first TLS record arrives in.
func TestTheRealNfqws2CutsTheClientHelloOfANameItIsGiven(t *testing.T) {
	store := liveStore(t)

	near, segments := farServer(t)
	if got := segments("example.com"); len(got) != 1 {
		t.Fatalf("without the bypass the record came in %v: the test proves nothing", got)
	}

	plan, _, err := PlanFrom([]byte(`{"dpiEngine":{"profiles":[{"names":["example.com"],` +
		`"strategy":{"tls":{"split":["midsld"]}}}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	invocation, err := Build(plan, Environment{Interfaces: []uint32{near}}, rand.Reader, Nfqws2)
	if err != nil {
		t.Fatal(err)
	}
	run, err := store.Start(context.Background(), invocation)
	if err != nil {
		t.Fatalf("nfqws2 did not start: %v", err)
	}
	defer run.Stop()

	if got := segments("example.com"); len(got) < 2 {
		t.Errorf("with the bypass the record came in %v", got)
	}
	if got := segments("example.org"); len(got) != 1 {
		t.Errorf("a name outside the list came in %v", got)
	}
}

// The real nfqws2 holds its queue while it lives, so a run a dead service
// left keeps the next from capturing until it is ended.
func TestTheRealNfqws2LeftRunningHoldsTheQueueUntilEnded(t *testing.T) {
	first, next := liveStore(t), liveStore(t)
	plan, _, err := PlanFrom([]byte(`{"dpiEngine":{"profiles":[{"names":["example.com"],` +
		`"strategy":{"tls":{"split":["midsld"]}}}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	invocation, err := Build(plan, Environment{Interfaces: []uint32{1}}, rand.Reader, Nfqws2)
	if err != nil {
		t.Fatal(err)
	}
	leftover, err := first.Start(context.Background(), invocation)
	if err != nil {
		t.Fatalf("nfqws2 did not start: %v", err)
	}
	defer leftover.Stop()
	if _, err := next.Start(context.Background(), invocation); !errors.Is(err, ErrStartFailed) {
		t.Fatalf("a second nfqws2 beside the first reads %v", err)
	}

	if err := EndLeftover(first.Directory); err != nil {
		t.Fatalf("the leftover was not ended: %v", err)
	}

	select {
	case <-leftover.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the leftover still runs")
	}
	run, err := next.Start(context.Background(), invocation)
	if err != nil {
		t.Fatalf("the next nfqws2 did not start: %v", err)
	}
	run.Stop()
}

// liveStore installs the release's archive as GitHub would serve it. Needs
// root: VERQIS_LIVE_ZAPRET=<zapret2-v1.0.7.zip>.
func liveStore(t *testing.T) *Store {
	t.Helper()
	archive := os.Getenv("VERQIS_LIVE_ZAPRET")
	if archive == "" {
		t.Skip("set VERQIS_LIVE_ZAPRET to the release's archive, as root")
	}
	content, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	github := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(content)
	}))
	t.Cleanup(github.Close)
	source := Release
	source.URL = github.URL
	store := &Store{Directory: t.TempDir(), Source: source, Client: github.Client()}
	if err := store.Install(context.Background()); err != nil {
		t.Fatalf("the release did not install: %v", err)
	}
	return store
}

// farServer puts 198.18.1.1:443 in a namespace behind a veth from this one
// and answers its index here. segments dials it with a ClientHello for [name]
// and answers the TCP segments that carried the client's bytes.
func farServer(t *testing.T) (uint32, func(name string) map[uint32]int) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	origin, err := netns.Get()
	if err != nil {
		t.Skipf("no namespaces here: %v", err)
	}
	far, err := netns.New()
	if err != nil {
		t.Skipf("no namespaces here: %v", err)
	}
	t.Cleanup(func() { _ = far.Close(); _ = origin.Close() })
	if err := netns.Set(origin); err != nil {
		t.Fatal(err)
	}

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "verqisz0"}, PeerName: "verqisz1"}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Skipf("no interface to stage on: %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(veth) })
	peer, err := netlink.LinkByName("verqisz1")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsFd(peer, int(far)); err != nil {
		t.Fatal(err)
	}
	here, err := netlink.LinkByName("verqisz0")
	if err != nil {
		t.Fatal(err)
	}
	address, _ := netlink.ParseAddr("198.18.1.2/24")
	if err := netlink.AddrAdd(here, address); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(here); err != nil {
		t.Fatal(err)
	}

	if err := netns.Set(far); err != nil {
		t.Fatal(err)
	}
	there, err := netlink.LinkByName("verqisz1")
	if err == nil {
		address, _ = netlink.ParseAddr("198.18.1.1/24")
		err = netlink.AddrAdd(there, address)
	}
	if err == nil {
		err = netlink.LinkSetUp(there)
	}
	var listener net.Listener
	var packets int
	if err == nil {
		listener, err = net.Listen("tcp4", "198.18.1.1:443")
	}
	if err == nil {
		packets, err = unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, int(htons(unix.ETH_P_IP)))
	}
	if err == nil {
		err = unix.Bind(packets, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP), Ifindex: there.Attrs().Index})
	}
	if setErr := netns.Set(origin); err == nil {
		err = setErr
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close(); unix.Close(packets) })
	_ = unix.SetsockoptTimeval(packets, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200_000})

	var accepting sync.WaitGroup
	segments := func(name string) map[uint32]int {
		accepting.Add(1)
		go func() {
			defer accepting.Done()
			if connection, err := listener.Accept(); err == nil {
				time.Sleep(time.Second)
				connection.Close()
			}
		}()
		client, err := net.DialTimeout("tcp4", "198.18.1.1:443", 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = client.SetDeadline(time.Now().Add(time.Second))
		// One key share keeps the ClientHello under the MSS, so offload does not cut it.
		_ = tls.Client(client, &tls.Config{ServerName: name, CurvePreferences: []tls.CurveID{tls.X25519}}).Handshake()
		port := client.LocalAddr().(*net.TCPAddr).Port
		client.Close()
		accepting.Wait()
		return dataSegments(packets, uint16(port))
	}
	return uint32(here.Attrs().Index), segments
}

// dataSegments drains the socket and answers the length of each segment from
// [port] that carries data, by its sequence number: a retransmission is not a
// cut, and the server writes nothing, so they are the ClientHello's.
func dataSegments(packets int, port uint16) map[uint32]int {
	frame := make([]byte, 65536)
	starts := map[uint32]int{}
	for {
		length, _, err := unix.Recvfrom(packets, frame, 0)
		if err != nil {
			return starts
		}
		packet := frame[:length]
		if len(packet) < 20 || packet[9] != unix.IPPROTO_TCP {
			continue
		}
		header := int(packet[0]&0x0F) * 4
		segment := packet[header:]
		if len(segment) < 20 || binary.BigEndian.Uint16(segment[0:]) != port {
			continue
		}
		if data := len(segment) - int(segment[12]>>4)*4; data > 0 {
			starts[binary.BigEndian.Uint32(segment[4:])] = data
		}
	}
}

func htons(value uint16) uint16 { return value<<8 | value>>8 }
