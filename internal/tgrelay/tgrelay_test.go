package tgrelay

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/within"
	"verqis.local/netkit/proxyport/porttest"
	"verqis.local/netkit/socks5"
)

// host is a relay over a data directory of its own, whose egress the test sets.
func host(t *testing.T, egress *atomic.Int32) *Host {
	t.Helper()
	relay := New(t.TempDir(), func() killswitch.Egress { return killswitch.Egress(egress.Load()) })
	t.Cleanup(func() { _ = relay.Forget() })
	return relay
}

// freePort is a loopback port nothing listens on a moment later.
func freePort(t *testing.T) uint16 {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return netip.MustParseAddrPort(listener.Addr().String()).Port()
}

func open(port uint16) Settings {
	return Settings{Enabled: true, Port: port, User: "telegram", Password: "secret"}
}

func loopback(port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
}

var datacenter = socks5.Target{Address: netip.MustParseAddr("149.154.167.51"), Port: 443}

// A port without credentials is refused before anything opens: it would carry
// any program on the machine past the kill switch.
func TestAPortWithoutCredentialsIsRefused(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)
	settings := open(freePort(t))
	settings.Password = ""
	if _, err := relay.Set(settings); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a port with no password answered %v", err)
	}
	if status := relay.Status(); status.State != StateOff {
		t.Errorf("the refused port came out %+v", status)
	}
}

// The port the client stated is open again on the next run of the service,
// before any client states it.
func TestThePortOutlivesARestart(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)
	port := freePort(t)
	status, err := relay.Set(open(port))
	if err != nil || status.State != StateListening || status.Port != port {
		t.Fatalf("the port came out %+v, %v", status, err)
	}
	relay.mutex.Lock()
	relay.closeLocked()
	relay.mutex.Unlock()

	again := New(t.TempDir(), relay.egress)
	again.path = relay.path
	t.Cleanup(func() { _ = again.Forget() })
	again.Restore()
	if status := again.Status(); status.State != StateListening || status.Port != port {
		t.Errorf("after a restart the port came out %+v", status)
	}
}

// A port keeps what it was opened with, so anything the client changes opens it again and nothing else does.
func TestAChangeOfAnySettingOpensThePortAgainAndTheSameOnesDoNot(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)
	current := open(freePort(t))
	if _, err := relay.Set(current); err != nil {
		t.Fatal(err)
	}
	opened := func() any {
		relay.mutex.Lock()
		defer relay.mutex.Unlock()
		return relay.port
	}
	held := opened()
	if held == nil {
		t.Fatal("the port did not open")
	}

	if _, err := relay.Set(current); err != nil {
		t.Fatal(err)
	}
	if opened() != held {
		t.Fatal("the same settings opened the port again")
	}
	for name, change := range map[string]func(*Settings){
		"a user":      func(settings *Settings) { settings.User = "other" },
		"a password":  func(settings *Settings) { settings.Password = "another" },
		"a front":     func(settings *Settings) { settings.Fronting = []string{"front.example"} },
		"a worker":    func(settings *Settings) { settings.Workers = []string{"worker.example"} },
		"a community": func(settings *Settings) { settings.Community = []string{"community.example"} },
		"a port":      func(settings *Settings) { settings.Port = freePort(t) },
	} {
		change(&current)
		if _, err := relay.Set(current); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if again := opened(); again == held || again == nil {
			t.Errorf("%s did not open the port again", name)
		} else {
			held = again
		}
	}
}

// A port another program holds is said failed rather than silently off.
func TestABusyPortIsSaidFailed(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var egress atomic.Int32
	relay := host(t, &egress)
	busy := netip.MustParseAddrPort(listener.Addr().String()).Port()
	if status, _ := relay.Set(open(busy)); status.State != StateFailed {
		t.Errorf("a busy port came out %+v", status)
	}
}

// The client states its settings again whenever it can, so a port that failed opens as soon as it can.
func TestThePortThatFailedOpensOnceTheSameSettingsAreStatedAgain(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var egress atomic.Int32
	relay := host(t, &egress)
	busy := netip.MustParseAddrPort(listener.Addr().String()).Port()
	if status, _ := relay.Set(open(busy)); status.State != StateFailed {
		t.Fatalf("a busy port came out %+v", status)
	}
	listener.Close()

	if status, err := relay.Set(open(busy)); err != nil || status.State != StateListening {
		t.Errorf("the port came out %+v, %v once it was free", status, err)
	}
}

func TestACheckUnderTheKillSwitchAsksNothing(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := relay.Check(cancelled, Settings{}.Endpoints); err != nil {
		t.Errorf("a check with the way open answered %v", err)
	}
	egress.Store(int32(killswitch.EgressShut))
	if _, err := relay.Check(cancelled, Settings{}.Endpoints); !errors.Is(err, ErrHeld) {
		t.Errorf("a check under the kill switch answered %v, want ErrHeld", err)
	}
}

func TestAMovedNetworkIsNoTroubleWithOrWithoutAPortOpen(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)

	relay.NetworkMoved()
	if _, err := relay.Set(open(freePort(t))); err != nil {
		t.Fatal(err)
	}
	relay.NetworkMoved()
}

// The port carries Telegram's datacenters alone: a program pointed at it gets
// nothing else through.
func TestThePortRefusesAnythingButADatacenter(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)
	port := freePort(t)
	if _, err := relay.Set(open(port)); err != nil {
		t.Fatal(err)
	}
	for name, where := range map[string]socks5.Target{
		"an address":   {Address: netip.MustParseAddr("192.0.2.1"), Port: 443},
		"a name":       {Name: "example.com", Port: 443},
		"a datacenter": datacenter,
	} {
		t.Run(name, func(t *testing.T) {
			connection, code := porttest.Speak(t, loopback(port), "telegram", "secret", where)
			defer connection.Close()
			want := byte(socks5.ReplyNotAllowed)
			if where == datacenter {
				want = socks5.ReplySucceeded
			}
			if code != want {
				t.Errorf("answered %#x, want %#x", code, want)
			}
		})
	}
}

// While the kill switch blocks with no tunnel up, the port refuses Telegram too
// and says it holds: the service's own sockets pass the filters.
func TestTheKillSwitchHoldsThePort(t *testing.T) {
	var egress atomic.Int32
	egress.Store(int32(killswitch.EgressShut))
	relay := host(t, &egress)
	port := freePort(t)
	status, err := relay.Set(open(port))
	if err != nil || !status.Held {
		t.Fatalf("a port under the kill switch came out %+v, %v", status, err)
	}
	connection, code := porttest.Speak(t, loopback(port), "telegram", "secret", datacenter)
	defer connection.Close()
	if code != socks5.ReplyNotAllowed {
		t.Errorf("a datacenter under the kill switch answered %#x", code)
	}

	egress.Store(int32(killswitch.EgressTunnel))
	if relay.Status().Held {
		t.Error("the port still said it holds with a tunnel up")
	}
}

// A forgotten relay is closed, and so is the next run's.
func TestAForgottenRelayStaysClosed(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)
	if _, err := relay.Set(open(freePort(t))); err != nil {
		t.Fatal(err)
	}
	if err := relay.Forget(); err != nil {
		t.Fatal(err)
	}
	if status := relay.Status(); status.State != StateOff {
		t.Errorf("a forgotten relay came out %+v", status)
	}
	again := New(t.TempDir(), relay.egress)
	again.path = relay.path
	again.Restore()
	if status := again.Status(); status.State != StateOff {
		t.Errorf("the next run opened a forgotten relay: %+v", status)
	}
}

// listening accepts one connection on loopback and hands it to the test.
func listening(t *testing.T) (uint16, <-chan net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		if connection, err := listener.Accept(); err == nil {
			accepted <- connection
		}
	}()
	return netip.MustParseAddrPort(listener.Addr().String()).Port(), accepted
}

// cutOff answers whether the far end of [connection] sees it closed.
func cutOff(t *testing.T, connection net.Conn) bool {
	t.Helper()
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := connection.Read(make([]byte, 1))
	return errors.Is(err, io.EOF)
}

// A flow opened before the kill switch shut egress is cut, not left carrying
// Telegram past the filters the service's own process passes.
func TestShuttingEgressCutsTheFlowsAlreadyOpen(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)
	relay.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	port, accepted := listening(t)
	connection, err := dialer{relay}.Dial(t.Context(), net.JoinHostPort("front.example", fmt.Sprint(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	far := within.Receive(t, accepted, "the far end to accept")

	egress.Store(int32(killswitch.EgressShut))
	relay.EgressMoved()
	if !cutOff(t, far) {
		t.Error("a flow opened before the kill switch went on carrying")
	}
}

// A dial under way when egress shut is closed as it lands.
func TestADialThatLandsAfterEgressShutIsClosed(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)
	relay.resolve = func(context.Context, string) ([]netip.Addr, error) {
		egress.Store(int32(killswitch.EgressShut))
		relay.EgressMoved()
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	port, accepted := listening(t)
	if _, err := (dialer{relay}).Dial(t.Context(), net.JoinHostPort("front.example", fmt.Sprint(port))); !errors.Is(err, ErrHeld) {
		t.Fatalf("a dial that landed under the kill switch answered %v", err)
	}
	if !cutOff(t, <-accepted) {
		t.Error("a dial that landed under the kill switch stayed open")
	}
}

// handshake is a client's obfuscated MTProto opening: random key material and
// the intermediate tag encrypted under it.
func handshake(t *testing.T) []byte {
	t.Helper()
	header := make([]byte, 64)
	if _, err := rand.Read(header[:56]); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(header[8:40])
	if err != nil {
		t.Fatal(err)
	}
	keystream := make([]byte, 64)
	cipher.NewCTR(block, header[40:56]).XORKeyStream(keystream, keystream)
	for index := 56; index < 60; index++ {
		header[index] = 0xee ^ keystream[index]
	}
	return header
}

// A client that leaves while its datacenter is still being looked for calls
// that search off, and only its own: the next client's goes on.
func TestAClientLeavingCallsOffItsOwnDial(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)
	dials := make(chan context.Context)
	relay.resolve = func(ctx context.Context, _ string) ([]netip.Addr, error) {
		dials <- ctx
		<-ctx.Done()
		return nil, ctx.Err()
	}
	port := freePort(t)
	if _, err := relay.Set(open(port)); err != nil {
		t.Fatal(err)
	}
	dialFor := func() (net.Conn, context.Context) {
		connection, code := porttest.Speak(t, loopback(port), "telegram", "secret", datacenter)
		if code != socks5.ReplySucceeded {
			t.Fatalf("a datacenter answered %#x", code)
		}
		if _, err := connection.Write(handshake(t)); err != nil {
			t.Fatal(err)
		}
		return connection, <-dials
	}
	first, firstDial := dialFor()
	second, secondDial := dialFor()
	defer second.Close()

	_ = first.Close()
	select {
	case <-firstDial.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the dial went on after its client left")
	}
	if secondDial.Err() != nil {
		t.Error("another client's dial was called off with it")
	}
}

// A document that would not read at the start is read again, and the port it
// keeps opens with no client.
func TestARelayThatWouldNotReadIsReadAgain(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)
	port := freePort(t)
	if _, err := relay.Set(open(port)); err != nil {
		t.Fatal(err)
	}
	relay.mutex.Lock()
	relay.closeLocked()
	relay.mutex.Unlock()
	if err := os.Rename(relay.path, relay.path+".aside"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(relay.path, "inside"), 0o755); err != nil {
		t.Fatal(err)
	}

	again := New(t.TempDir(), relay.egress)
	again.path = relay.path
	t.Cleanup(func() { _ = again.Forget() })
	var reread func() bool
	again.reread = func(read func() bool) { reread = read }
	again.Restore()
	if reread == nil || again.Status().State != StateOff {
		t.Fatalf("a relay that would not read came out %+v", again.Status())
	}
	if err := os.RemoveAll(relay.path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(relay.path+".aside", relay.path); err != nil {
		t.Fatal(err)
	}
	if !reread() {
		t.Fatal("a relay that reads now was owed another read")
	}
	if status := again.Status(); status.State != StateListening || status.Port != port {
		t.Errorf("the relay read again came out %+v", status)
	}
}

// A change whose write failed is written down as the service closes, should the
// disk take it by then, and the next run opens the port.
func TestARelayNotWrittenDownIsWrittenAsTheServiceCloses(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)
	relay.writes.Pace = jsonstore.Pace{First: time.Hour}
	if err := os.MkdirAll(filepath.Join(relay.path, "inside"), 0o755); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	if _, err := relay.Set(open(port)); err == nil {
		t.Fatal("a document in place of a directory was written")
	}
	if err := os.RemoveAll(relay.path); err != nil {
		t.Fatal(err)
	}

	if err := relay.Settle(); err != nil {
		t.Fatalf("the owed write failed again: %v", err)
	}
	relay.mutex.Lock()
	relay.closeLocked()
	relay.mutex.Unlock()

	again := New(t.TempDir(), relay.egress)
	again.path = relay.path
	t.Cleanup(func() { _ = again.Forget() })
	again.Restore()
	if status := again.Status(); status.State != StateListening || status.Port != port {
		t.Errorf("after a restart the port came out %+v", status)
	}
}

// What a client states while the document will not read outranks the read that
// gets through later.
func TestARelayStatedMeanwhileOutranksTheReadAgain(t *testing.T) {
	var egress atomic.Int32
	relay := host(t, &egress)
	if err := os.MkdirAll(filepath.Join(relay.path, "inside"), 0o755); err != nil {
		t.Fatal(err)
	}
	var reread func() bool
	relay.reread = func(read func() bool) { reread = read }
	relay.Restore()
	relay.writes.Pace = jsonstore.Pace{First: time.Hour}
	if _, err := relay.Set(open(freePort(t))); err == nil {
		t.Fatal("a document in place of a directory was written")
	}
	if err := os.RemoveAll(relay.path); err != nil {
		t.Fatal(err)
	}
	if err := jsonstore.Save(relay.path, Settings{}); err != nil {
		t.Fatal(err)
	}
	if !reread() {
		t.Fatal("a relay that reads now was owed another read")
	}
	if status := relay.Status(); status.State != StateListening {
		t.Errorf("a read that came late closed the port a client stated: %+v", status)
	}
}
