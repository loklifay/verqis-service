package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
	"weak"

	"verqis.local/netkit/proxyport"
	"verqis.local/netkit/proxyport/porttest"
	"verqis.local/netkit/socks5"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/flowcond"
	"verqis-service/internal/within"
)

// namedWay sends every flow to one address and records what it was asked for.
type namedWay struct {
	to netip.AddrPort

	// silent resolves nothing, like a name nobody knows.
	silent bool
	// answers are what a name resolves to here, [to] without them.
	answers []netip.Addr
	// dead are addresses that never connect.
	dead []netip.Addr

	mutex    sync.Mutex
	asked    []Target
	resolves int
}

func (w *namedWay) Dial(ctx context.Context, where Target) (net.Conn, error) {
	w.mutex.Lock()
	w.asked = append(w.asked, where)
	w.mutex.Unlock()
	if slices.Contains(w.dead, where.Address) {
		return nil, errors.New("the address does not answer")
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", w.to.String())
}

func (w *namedWay) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
}

func (w *namedWay) Resolve(context.Context, string) ([]netip.Addr, error) {
	w.mutex.Lock()
	w.resolves++
	w.mutex.Unlock()
	if w.silent {
		return nil, errors.New("nothing answered for the name")
	}
	if w.answers != nil {
		return w.answers, nil
	}
	return []netip.Addr{w.to.Addr()}, nil
}

func (w *namedWay) lookups() int {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	return w.resolves
}

func (w *namedWay) targets() []Target {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	return append([]Target(nil), w.asked...)
}

func serverOn(t *testing.T, policy Policy, tunnel, bypass Way) *Server {
	t.Helper()
	server := &Server{
		Port: proxyport.Port{
			Listen:   netip.MustParseAddrPort("127.0.0.1:0"),
			User:     "user",
			Password: "secret",
		},
		Policy: policy,
		Tunnel: tunnel,
		Bypass: bypass,
	}
	if err := server.Start(); err != nil {
		t.Fatalf("the port would not open: %v", err)
	}
	t.Cleanup(server.Close)
	return server
}

func TestTheRuleAboutTheNameChoosesTheWayOut(t *testing.T) {
	far := porttest.EchoServer(t)
	tunnel := &namedWay{to: far}
	bypass := &namedWay{to: far}
	policy := Policy{Names: dnsroute.NameRules([]dnsroute.Rule{
		{Kind: dnsroute.KindZone, Value: "example.com", Direction: dnsroute.DirectionBypass},
	}, dnsroute.DirectionTunnel)}
	server := serverOn(t, policy, tunnel, bypass)

	_, code := porttest.Speak(t, server.Address(), "user", "secret", Target{Name: "files.example.com", Port: 443})
	if code != socks5.ReplySucceeded {
		t.Fatalf("the named flow was answered %d, want success", code)
	}
	if len(bypass.targets()) != 1 || len(tunnel.targets()) != 0 {
		t.Fatalf("the flow went to the wrong way out: tunnel %v, bypass %v", tunnel.targets(), bypass.targets())
	}
	if asked := bypass.targets()[0]; asked.Name != "files.example.com" {
		t.Errorf("the way out was asked for %v, want the name", asked)
	}

	_, code = porttest.Speak(t, server.Address(), "user", "secret", Target{Name: "elsewhere.org", Port: 443})
	if code != socks5.ReplySucceeded {
		t.Fatalf("the default flow was answered %d, want success", code)
	}
	if len(tunnel.targets()) != 1 {
		t.Errorf("the default did not send the flow into the tunnel: %v", tunnel.targets())
	}
}

func TestARefusedNameIsAnsweredWithARefusal(t *testing.T) {
	far := porttest.EchoServer(t)
	policy := Policy{Names: dnsroute.NameRules([]dnsroute.Rule{
		{Kind: dnsroute.KindDomain, Value: "ads.example.com", Direction: dnsroute.DirectionBlock},
	}, dnsroute.DirectionTunnel)}
	tunnel := &namedWay{to: far}
	server := serverOn(t, policy, tunnel, nil)

	if _, code := porttest.Speak(t, server.Address(), "user", "secret", Target{Name: "ads.example.com", Port: 443}); code != socks5.ReplyNotAllowed {
		t.Errorf("the refused name was answered %d, want a refusal", code)
	}
	if len(tunnel.targets()) != 0 {
		t.Errorf("a refused flow still reached a way out: %v", tunnel.targets())
	}
}

func TestAHeldNameIsRefusedOnItsPortAlone(t *testing.T) {
	far := porttest.EchoServer(t)
	policy := Policy{Names: dnsroute.NameRules([]dnsroute.Rule{
		{Kind: dnsroute.KindZone, Value: "example.com", Direction: dnsroute.DirectionBypass},
		{Kind: dnsroute.KindZone, Value: "example.com", Direction: dnsroute.DirectionBlock,
			When: flowcond.Condition{Protocol: flowcond.TCP, Ports: "443"}},
	}, dnsroute.DirectionTunnel)}
	bypass := &namedWay{to: far}
	server := serverOn(t, policy, nil, bypass)

	if _, code := porttest.Speak(t, server.Address(), "user", "secret", Target{Name: "files.example.com", Port: 443}); code != socks5.ReplyNotAllowed {
		t.Errorf("the held flow was answered %d, want a refusal", code)
	}
	if _, code := porttest.Speak(t, server.Address(), "user", "secret", Target{Name: "files.example.com", Port: 80}); code != socks5.ReplySucceeded {
		t.Errorf("a flow the condition does not hold was answered %d, want success", code)
	}
	if len(bypass.targets()) != 1 {
		t.Errorf("dialled %v, want the flow to port 80 alone", bypass.targets())
	}
}

func TestAHeldAddressIsRefusedOnItsPortAlone(t *testing.T) {
	far := porttest.EchoServer(t)
	policy := Policy{
		Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel},
		Held: []flowcond.Refusal{{
			Prefix: netip.MustParsePrefix("203.0.113.0/24"),
			When:   flowcond.Condition{Ports: "443"},
		}},
	}
	tunnel := &namedWay{to: far}
	server := serverOn(t, policy, tunnel, nil)

	if _, code := porttest.Speak(t, server.Address(), "user", "secret", Target{Address: refusedAddress, Port: 443}); code != socks5.ReplyNotAllowed {
		t.Errorf("the held flow was answered %d, want a refusal", code)
	}
	if _, code := porttest.Speak(t, server.Address(), "user", "secret", Target{Address: refusedAddress, Port: 80}); code != socks5.ReplySucceeded {
		t.Errorf("a flow the condition does not hold was answered %d, want success", code)
	}
}

func TestAFlowWithNoWayOutIsRefused(t *testing.T) {
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, nil, nil)

	if _, code := porttest.Speak(t, server.Address(), "user", "secret", Target{Name: "example.com", Port: 80}); code == socks5.ReplySucceeded {
		t.Error("a flow with no way out was answered with success")
	}
}

func TestANameNothingAnsweredForTakesTheDefault(t *testing.T) {
	far := porttest.EchoServer(t)
	tunnel := &namedWay{to: far, silent: true}
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, tunnel, nil)

	_, code := porttest.Speak(t, server.Address(), "user", "secret", Target{Name: "nothing.invalid", Port: 443})

	if code != socks5.ReplySucceeded {
		t.Fatalf("the flow was answered %d, want success", code)
	}
	if len(tunnel.targets()) != 1 {
		t.Errorf("the flow did not reach the default way out: %v", tunnel.targets())
	}
}

// The password guards only the control connection, so a neighbour guessing the port
// must not take over the association.
func TestAnAssociationTakesDatagramsFromItsCallerAlone(t *testing.T) {
	far := porttest.UDPEchoServer(t)
	way := &namedWay{to: far}
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, way, nil)

	stranger, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("the neighbour could not open a socket: %v", err)
	}
	defer stranger.Close()

	mine, port, _ := associated(t, server)

	toFar := Target{Address: far.Addr(), Port: far.Port()}
	if _, err = stranger.WriteToUDPAddrPort(socks5.EncodeDatagram(toFar, []byte("theirs")), port); err != nil {
		t.Fatalf("the neighbour could not send: %v", err)
	}
	if _, err = mine.WriteToUDPAddrPort(socks5.EncodeDatagram(toFar, []byte("mine")), port); err != nil {
		t.Fatalf("the caller could not send: %v", err)
	}

	_ = mine.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, porttest.MaxDatagram)
	count, _, err := mine.ReadFromUDPAddrPort(buffer)
	if err != nil {
		t.Fatalf("the caller heard nothing back: %v", err)
	}
	_, body, err := socks5.ParseDatagram(buffer[:count])
	if err != nil {
		t.Fatalf("the answer was malformed: %v", err)
	}
	if string(body) != "mine" {
		t.Errorf("the answer carried %q", body)
	}

	_ = stranger.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if count, _, err = stranger.ReadFromUDPAddrPort(buffer); err == nil {
		t.Errorf("the neighbour was answered with %q", buffer[:count])
	}
}

func TestAHeldAddressDropsTheDatagramsToItsPortAlone(t *testing.T) {
	held := porttest.UDPEchoServer(t)
	open := porttest.UDPEchoServer(t)
	policy := Policy{
		Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel},
		Held: []flowcond.Refusal{{
			Prefix: netip.PrefixFrom(held.Addr(), 32),
			When:   flowcond.Condition{Protocol: flowcond.UDP, Ports: strconv.Itoa(int(held.Port()))},
		}},
	}
	server := serverOn(t, policy, &namedWay{to: open}, nil)

	mine, port, _ := associated(t, server)

	buffer := make([]byte, porttest.MaxDatagram)
	for _, far := range []netip.AddrPort{held, open} {
		if _, err := mine.WriteToUDPAddrPort(socks5.EncodeDatagram(Target{Address: far.Addr(), Port: far.Port()}, []byte("x")), port); err != nil {
			t.Fatalf("the caller could not send: %v", err)
		}
	}
	_ = mine.SetReadDeadline(time.Now().Add(2 * time.Second))
	count, _, err := mine.ReadFromUDPAddrPort(buffer)
	if err != nil {
		t.Fatalf("the caller heard nothing back: %v", err)
	}
	if answering, _, err := socks5.ParseDatagram(buffer[:count]); err != nil || answering.Port != open.Port() {
		t.Errorf("the first answer came from %v (%v), want the port no condition holds", answering, err)
	}
	_ = mine.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if count, _, err = mine.ReadFromUDPAddrPort(buffer); err == nil {
		t.Errorf("the held port answered with %q", buffer[:count])
	}
}

// Naming another host would hand a neighbour on a shared port the owner's datagrams.
func TestAnAssociationCannotNameAnotherHost(t *testing.T) {
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, &namedWay{}, nil)

	_, code, _ := porttest.Associate(t, server.Address(), "user", "secret",
		Target{Address: netip.MustParseAddr("127.0.0.2"), Port: 1234})

	if code != socks5.ReplyNotAllowed {
		t.Errorf("an association for another host was answered %d, want a refusal", code)
	}
}

// An association asked for without a port takes its caller from the first
// datagram, and one that is not a datagram at all names no caller.
func TestAMalformedDatagramDoesNotTakeTheAssociation(t *testing.T) {
	far := porttest.UDPEchoServer(t)
	way := &namedWay{to: far}
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, way, nil)

	mine, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("the caller could not open a socket: %v", err)
	}
	defer mine.Close()
	stranger, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("the neighbour could not open a socket: %v", err)
	}
	defer stranger.Close()

	_, code, port := porttest.Associate(t, server.Address(), "user", "secret", Target{Address: netip.IPv4Unspecified()})
	if code != socks5.ReplySucceeded {
		t.Fatalf("the association was refused with %d", code)
	}

	if _, err = stranger.WriteToUDPAddrPort([]byte{0}, port); err != nil {
		t.Fatalf("the neighbour could not send: %v", err)
	}
	toFar := Target{Address: far.Addr(), Port: far.Port()}
	if _, err = mine.WriteToUDPAddrPort(socks5.EncodeDatagram(toFar, []byte("mine")), port); err != nil {
		t.Fatalf("the caller could not send: %v", err)
	}

	_ = mine.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, porttest.MaxDatagram)
	count, _, err := mine.ReadFromUDPAddrPort(buffer)
	if err != nil {
		t.Fatalf("the malformed datagram took the association: %v", err)
	}
	if _, body, err := socks5.ParseDatagram(buffer[:count]); err != nil || string(body) != "mine" {
		t.Errorf("the answer carried %q, %v", body, err)
	}
}

func TestAnAssociationRelaysAnswersOnlyFromWhereItSent(t *testing.T) {
	far, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("the far end could not open a socket: %v", err)
	}
	defer far.Close()
	stranger, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("the stranger could not open a socket: %v", err)
	}
	defer stranger.Close()
	farAt := far.LocalAddr().(*net.UDPAddr).AddrPort()
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, &namedWay{to: farAt}, nil)

	mine, port, _ := associated(t, server)

	if _, err = mine.WriteToUDPAddrPort(socks5.EncodeDatagram(Target{Address: farAt.Addr(), Port: farAt.Port()}, []byte("mine")), port); err != nil {
		t.Fatalf("the caller could not send: %v", err)
	}
	buffer := make([]byte, porttest.MaxDatagram)
	_ = far.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, outside, err := far.ReadFromUDPAddrPort(buffer)
	if err != nil {
		t.Fatalf("the far end heard nothing: %v", err)
	}

	if _, err = stranger.WriteToUDPAddrPort([]byte("unasked"), outside); err != nil {
		t.Fatalf("the stranger could not send: %v", err)
	}
	if _, err = far.WriteToUDPAddrPort([]byte("answer"), outside); err != nil {
		t.Fatalf("the far end could not answer: %v", err)
	}

	_ = mine.SetReadDeadline(time.Now().Add(2 * time.Second))
	count, _, err := mine.ReadFromUDPAddrPort(buffer)
	if err != nil {
		t.Fatalf("the caller heard nothing back: %v", err)
	}
	_, body, err := socks5.ParseDatagram(buffer[:count])
	if err != nil {
		t.Fatalf("the answer was malformed: %v", err)
	}
	if string(body) != "answer" {
		t.Errorf("the caller was handed %q", body)
	}
}

// wrappedWay hands out sockets that are not the machine's own, as the userspace stack does.
type wrappedWay struct{ namedWay }

func (w *wrappedWay) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	opened, err := w.namedWay.ListenPacket(ctx)
	return struct{ net.PacketConn }{opened}, err
}

// A socket of both families answers an IPv4 sender's address mapped into IPv6.
func TestAnAnswerComesBackThroughEveryKindOfSocket(t *testing.T) {
	far := porttest.UDPEchoServer(t)
	for about, way := range map[string]Way{"both families": Direct{}, "not the machine's": &wrappedWay{}} {
		t.Run(about, func(t *testing.T) {
			server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, way, nil)
			mine, port, _ := associated(t, server)
			if _, err := mine.WriteToUDPAddrPort(socks5.EncodeDatagram(Target{Address: far.Addr(), Port: far.Port()}, []byte("mine")), port); err != nil {
				t.Fatalf("the caller could not send: %v", err)
			}

			_ = mine.SetReadDeadline(time.Now().Add(2 * time.Second))
			buffer := make([]byte, porttest.MaxDatagram)
			count, _, err := mine.ReadFromUDPAddrPort(buffer)
			if err != nil {
				t.Fatalf("the caller heard nothing back: %v", err)
			}
			if from, _, err := socks5.ParseDatagram(buffer[:count]); err != nil || from.Address != far.Addr() || from.Port != far.Port() {
				t.Errorf("answered from %v (%v), want %v", from, err, far)
			}
		})
	}
}

// A flow that keeps writing keeps its answers when an association sprays
// datagrams at more addresses than it remembers.
func TestAFullAssociationForgetsOnlyWhereItWroteLongestAgo(t *testing.T) {
	recipients := &recipients{}
	at := time.Unix(1_000, 0)
	address := func(index int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(index >> 8), byte(index)}), 53)
	}
	for index := range sentMost {
		recipients.wrote(address(index), at.Add(time.Duration(index)*time.Millisecond))
	}

	recipients.wrote(address(0), at.Add(time.Hour))
	recipients.wrote(address(sentMost), at.Add(time.Hour+time.Millisecond))

	for _, kept := range []int{0, 2, sentMost - 1, sentMost} {
		if !recipients.asked(address(kept)) {
			t.Errorf("%v can no longer answer", address(kept))
		}
	}
	if recipients.asked(address(1)) {
		t.Errorf("the address written to longest ago outlived a full association")
	}
}

type scriptedSocket struct {
	net.PacketConn
	write    func(to netip.AddrPort) error
	arrivals chan netip.AddrPort
	closed   chan struct{}
	closing  sync.Once
}

func newScriptedSocket() *scriptedSocket {
	return &scriptedSocket{arrivals: make(chan netip.AddrPort), closed: make(chan struct{})}
}

func (s *scriptedSocket) WriteTo(body []byte, to net.Addr) (int, error) {
	return len(body), s.write(to.(*net.UDPAddr).AddrPort())
}

func (s *scriptedSocket) ReadFrom([]byte) (int, net.Addr, error) {
	select {
	case from := <-s.arrivals:
		return 1, net.UDPAddrFromAddrPort(from), nil
	case <-s.closed:
		return 0, nil, net.ErrClosed
	}
}

func (s *scriptedSocket) Close() error {
	s.closing.Do(func() { close(s.closed) })
	return nil
}

func (s *scriptedSocket) SetWriteDeadline(time.Time) error { return nil }

type scriptedWay struct {
	namedWay
	sockets []*scriptedSocket
}

func (w *scriptedWay) ListenPacket(context.Context) (net.PacketConn, error) {
	next := w.sockets[0]
	w.sockets = w.sockets[1:]
	return next, nil
}

func TestADatagramThatWasNotSentTakesNobodysPlace(t *testing.T) {
	refuse := false
	socket, next := newScriptedSocket(), newScriptedSocket()
	socket.write = func(netip.AddrPort) error {
		if refuse {
			return errors.New("no buffer space")
		}
		return nil
	}
	association := newAssociation(context.Background(), &Server{Policy: Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, Tunnel: &scriptedWay{sockets: []*scriptedSocket{socket, next}}}, nil, nil)
	defer association.close()
	far := association.socketFor(dnsroute.DirectionTunnel)
	send := func(port uint16) netip.AddrPort {
		address := netip.MustParseAddr("198.51.100.7")
		association.send(delivery{socket: far, address: address}, Target{Address: address, Port: port}, []byte("datagram"))
		return netip.AddrPortFrom(address, port)
	}
	first := send(1)
	for port := range uint16(sentMost - 1) {
		send(port + 2)
	}

	refuse = true
	refused := send(sentMost + 1)

	if !far.recipients.asked(first) {
		t.Error("a datagram that was not sent took the place of one that was")
	}
	if far.recipients.asked(refused) {
		t.Error("an address nothing was sent to may answer")
	}
	association.forget(dnsroute.DirectionTunnel, far)
	if association.socketFor(dnsroute.DirectionTunnel).recipients.asked(first) {
		t.Error("a new socket takes answers to what another one sent")
	}
}

func TestAnAnswerThatOutrunsItsWriteIsPassedOn(t *testing.T) {
	destination, stranger := netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("192.0.2.2:53")
	socket := newScriptedSocket()
	socket.write = func(to netip.AddrPort) error {
		for _, from := range []netip.AddrPort{to, stranger} {
			select {
			case socket.arrivals <- from:
			case <-socket.closed:
			}
		}
		return nil
	}
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, &scriptedWay{sockets: []*scriptedSocket{socket}}, nil)
	mine, port, _ := associated(t, server)

	if _, err := mine.WriteToUDPAddrPort(socks5.EncodeDatagram(Target{Address: destination.Addr(), Port: destination.Port()}, []byte("query")), port); err != nil {
		t.Fatalf("the caller could not send: %v", err)
	}

	_ = mine.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, porttest.MaxDatagram)
	count, _, err := mine.ReadFromUDPAddrPort(buffer)
	if err != nil {
		t.Fatalf("the caller heard nothing back: %v", err)
	}
	if from, _, err := socks5.ParseDatagram(buffer[:count]); err != nil || from.Address != destination.Addr() {
		t.Errorf("answered from %v (%v), want %v", from, err, destination)
	}
}

func TestANameForADatagramIsResolvedOnce(t *testing.T) {
	far := porttest.UDPEchoServer(t)
	way := &namedWay{to: far}
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, way, nil)

	mine, port, _ := associated(t, server)

	named := Target{Name: "echo.example", Port: far.Port()}
	if _, err := mine.WriteToUDPAddrPort(socks5.EncodeDatagram(named, []byte("mine")), port); err != nil {
		t.Fatalf("the caller could not send: %v", err)
	}

	_ = mine.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, porttest.MaxDatagram)
	if _, _, err := mine.ReadFromUDPAddrPort(buffer); err != nil {
		t.Fatalf("the caller heard nothing back: %v", err)
	}
	if asked := way.lookups(); asked != 1 {
		t.Errorf("the name was looked up %d times, want once", asked)
	}
}

func TestANewPolicyDecidesANameTheAssociationKnew(t *testing.T) {
	far := porttest.UDPEchoServer(t)
	tunnel, bypass := &namedWay{to: far}, &namedWay{to: far}
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, tunnel, bypass)
	session := newAssociation(context.Background(), server, nil, nil)

	first, err := session.route(Target{Name: "echo.example", Port: far.Port()})
	if err != nil || first.direction != dnsroute.DirectionTunnel {
		t.Fatalf("decided %v (%v), want the tunnel", first.direction, err)
	}
	if again, _ := session.route(Target{Name: "echo.example", Port: far.Port()}); again.direction != first.direction ||
		tunnel.lookups() != 1 {
		t.Fatalf("the same policy asked again: %d lookups", tunnel.lookups())
	}

	server.SetPolicy(Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionBypass}})
	moved, err := session.route(Target{Name: "echo.example", Port: far.Port() + 1})

	if err != nil || moved.direction != dnsroute.DirectionBypass {
		t.Errorf("decided %v (%v) after the new policy, want past the tunnel", moved.direction, err)
	}
}

// A policy indexes whole countries, and an association may outlive many of them.
func TestTheAnswersKeptHoldNoTableOfAPolicyReplaced(t *testing.T) {
	far := netip.MustParseAddrPort("192.0.2.7:53")
	server := &Server{Tunnel: &namedWay{to: far}, Bypass: &namedWay{silent: true}}
	session := newAssociation(context.Background(), server, nil, nil)
	server.SetPolicy(Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}})
	if _, err := session.route(Target{Name: "echo.example", Port: far.Port()}); err != nil {
		t.Fatalf("the name was not routed: %v", err)
	}
	answered := weak.Make(server.CurrentPolicy().index)
	server.SetPolicy(Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionBypass}})
	if _, err := session.route(Target{Name: "nowhere.example", Port: far.Port()}); err == nil {
		t.Fatal("a name nothing answered for was routed")
	}
	failed := weak.Make(server.CurrentPolicy().index)

	server.SetPolicy(Policy{})
	runtime.GC()

	if answered.Value() != nil || failed.Value() != nil {
		t.Errorf("tables of a replaced policy are held: by an answer %v, by a failure %v", answered.Value() != nil, failed.Value() != nil)
	}
	runtime.KeepAlive(session)
}

func TestANameThatDidNotResolveIsAskedAgainUnderANewPolicy(t *testing.T) {
	tunnel, bypass := &namedWay{silent: true}, &namedWay{to: netip.MustParseAddrPort("192.0.2.7:53")}
	server := &Server{Policy: Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, Tunnel: tunnel, Bypass: bypass}
	session := newAssociation(context.Background(), server, nil, nil)
	named := Target{Name: "nowhere.example", Port: 53}
	if _, err := session.route(named); err == nil {
		t.Fatal("a name nothing answered for was routed")
	}

	server.SetPolicy(Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionBypass}})
	moved, err := session.route(named)

	if err != nil || moved.direction != dnsroute.DirectionBypass {
		t.Errorf("decided %v (%v) after the new policy, want past the tunnel", moved.direction, err)
	}
}

// heldWay answers the lookups it is asked for once [release] is closed: with
// [answers], or else with a failure.
type heldWay struct {
	namedWay
	asked   chan struct{}
	release chan struct{}
}

func (w *heldWay) Resolve(context.Context, string) ([]netip.Addr, error) {
	w.asked <- struct{}{}
	<-w.release
	if w.answers != nil {
		return w.answers, nil
	}
	return nil, errors.New("nothing answered for the name")
}

// stalledWay waits out every lookup until its asker gives it up.
type stalledWay struct {
	namedWay
	asked    chan struct{}
	gaveUpOn chan struct{}
}

func (w *stalledWay) Resolve(ctx context.Context, _ string) ([]netip.Addr, error) {
	w.asked <- struct{}{}
	<-ctx.Done()
	w.gaveUpOn <- struct{}{}
	return nil, ctx.Err()
}

// associated opens a caller's socket and its association, answering both and
// the control connection that holds the association.
func associated(t *testing.T, server *Server) (*net.UDPConn, netip.AddrPort, net.Conn) {
	t.Helper()
	caller, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("the caller could not open a socket: %v", err)
	}
	t.Cleanup(func() { _ = caller.Close() })
	from := caller.LocalAddr().(*net.UDPAddr).AddrPort()
	control, code, port := porttest.Associate(t, server.Address(), "user", "secret", Target{Address: from.Addr(), Port: from.Port()})
	if code != socks5.ReplySucceeded {
		t.Fatalf("the association was refused with %d", code)
	}
	return caller, port, control
}

// The listener lives on, so a lookup bound to its lifetime would hold the
// association's reader for the whole timeout after its caller left.
func TestAClosedAssociationGivesUpItsLookupAndLeavesItsNeighbourBe(t *testing.T) {
	far := porttest.UDPEchoServer(t)
	way := &stalledWay{namedWay: namedWay{to: far}, asked: make(chan struct{}, 1), gaveUpOn: make(chan struct{}, 1)}
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, way, nil)
	leaving, leavingPort, leavingControl := associated(t, server)
	staying, stayingPort, _ := associated(t, server)

	named := Target{Name: "slow.example", Port: far.Port()}
	if _, err := leaving.WriteToUDPAddrPort(socks5.EncodeDatagram(named, []byte("late")), leavingPort); err != nil {
		t.Fatalf("the caller could not send: %v", err)
	}
	select {
	case <-way.asked:
	case <-time.After(2 * time.Second):
		t.Fatal("the name was never looked up")
	}
	_ = leavingControl.Close()

	select {
	case <-way.gaveUpOn:
	case <-time.After(2 * time.Second):
		t.Fatal("the lookup outlived the association that asked for it")
	}

	toFar := Target{Address: far.Addr(), Port: far.Port()}
	if _, err := staying.WriteToUDPAddrPort(socks5.EncodeDatagram(toFar, []byte("still here")), stayingPort); err != nil {
		t.Fatalf("the neighbour could not send: %v", err)
	}
	_ = staying.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, porttest.MaxDatagram)
	count, _, err := staying.ReadFromUDPAddrPort(buffer)
	if err != nil {
		t.Fatalf("the neighbour heard nothing back: %v", err)
	}
	if _, body, err := socks5.ParseDatagram(buffer[:count]); err != nil || string(body) != "still here" {
		t.Errorf("the neighbour heard %q (%v)", body, err)
	}
}

// A torrent client asks a new tracker by name on the socket its peers use.
func TestANameStillResolvingHoldsUpNoOtherDatagramOfItsAssociation(t *testing.T) {
	far := porttest.UDPEchoServer(t)
	way := &stalledWay{namedWay: namedWay{to: far}, asked: make(chan struct{}, 1), gaveUpOn: make(chan struct{}, 1)}
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, way, nil)
	caller, port, _ := associated(t, server)

	named := Target{Name: "tracker.example", Port: far.Port()}
	if _, err := caller.WriteToUDPAddrPort(socks5.EncodeDatagram(named, []byte("announce")), port); err != nil {
		t.Fatalf("the caller could not send: %v", err)
	}
	select {
	case <-way.asked:
	case <-time.After(2 * time.Second):
		t.Fatal("the name was never looked up")
	}
	toFar := Target{Address: far.Addr(), Port: far.Port()}
	if _, err := caller.WriteToUDPAddrPort(socks5.EncodeDatagram(toFar, []byte("peer")), port); err != nil {
		t.Fatalf("the caller could not send: %v", err)
	}

	_ = caller.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, porttest.MaxDatagram)
	count, _, err := caller.ReadFromUDPAddrPort(buffer)
	if err != nil {
		t.Fatalf("the datagram to a known address waited on the lookup: %v", err)
	}
	if _, body, err := socks5.ParseDatagram(buffer[:count]); err != nil || string(body) != "peer" {
		t.Errorf("heard %q (%v)", body, err)
	}
}

func TestAFailureTheOldPolicySawLateDoesNotHoldForTheNew(t *testing.T) {
	tunnel := &heldWay{asked: make(chan struct{}, 1), release: make(chan struct{})}
	bypass := &namedWay{to: netip.MustParseAddrPort("192.0.2.7:53")}
	server := &Server{Policy: Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, Tunnel: tunnel, Bypass: bypass}
	session := newAssociation(context.Background(), server, nil, nil)
	named := Target{Name: "late.example", Port: 53}
	failed := make(chan error, 1)
	go func() {
		_, err := session.route(named)
		failed <- err
	}()
	within.Receive(t, tunnel.asked, "the lookup reaching the tunnel")

	server.SetPolicy(Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionBypass}})
	close(tunnel.release)
	if err := within.Receive(t, failed, "the failed lookup"); err == nil {
		t.Fatal("the lookup that failed was routed")
	}
	moved, err := session.route(named)

	if err != nil || moved.direction != dnsroute.DirectionBypass {
		t.Errorf("decided %v (%v) after the new policy, want past the tunnel", moved.direction, err)
	}
}

func TestADatagramWhoseLookupANewPolicyCameDuringGoesTheNewWay(t *testing.T) {
	tunnel := &heldWay{asked: make(chan struct{}, 1), release: make(chan struct{})}
	tunnel.answers = []netip.Addr{netip.MustParseAddr("192.0.2.9")}
	bypass := &namedWay{to: netip.MustParseAddrPort("192.0.2.7:53")}
	server := &Server{Policy: Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, Tunnel: tunnel, Bypass: bypass}
	session := newAssociation(context.Background(), server, nil, nil)
	decided := make(chan route, 1)
	go func() {
		chosen, _ := session.route(Target{Name: "late.example", Port: 53})
		decided <- chosen
	}()
	within.Receive(t, tunnel.asked, "the lookup reaching the tunnel")

	server.SetPolicy(Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionBypass}})
	close(tunnel.release)

	if chosen := within.Receive(t, decided, "the datagram's route"); chosen.direction != dnsroute.DirectionBypass || chosen.address != bypass.to.Addr() {
		t.Errorf("sent %v to %v after the new policy, want past the tunnel to %v", chosen.direction, chosen.address, bypass.to.Addr())
	}
}

// brokenReadWay hands out a first socket that takes writes and fails its read.
type brokenReadWay struct {
	namedWay
	opened int
	closed chan struct{}
}

type brokenReadSocket struct {
	net.PacketConn
	closed chan struct{}
}

func (s *brokenReadSocket) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, errors.New("the socket broke")
}

func (s *brokenReadSocket) Close() error {
	select {
	case <-s.closed:
	default:
		close(s.closed)
	}
	return s.PacketConn.Close()
}

func (w *brokenReadWay) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	opened, err := w.namedWay.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}
	w.mutex.Lock()
	defer w.mutex.Unlock()
	w.opened++
	if w.opened == 1 {
		return &brokenReadSocket{PacketConn: opened, closed: w.closed}, nil
	}
	return opened, nil
}

func TestADirectionWhoseReaderStoppedOpensAnotherSocket(t *testing.T) {
	far := porttest.UDPEchoServer(t)
	way := &brokenReadWay{namedWay: namedWay{to: far}, closed: make(chan struct{})}
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, way, nil)

	mine, port, _ := associated(t, server)
	echo := socks5.EncodeDatagram(Target{Address: far.Addr(), Port: far.Port()}, []byte("mine"))
	if _, err := mine.WriteToUDPAddrPort(echo, port); err != nil {
		t.Fatalf("the caller could not send: %v", err)
	}
	select {
	case <-way.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("the socket whose reader stopped stayed open")
	}

	if _, err := mine.WriteToUDPAddrPort(echo, port); err != nil {
		t.Fatalf("the caller could not send again: %v", err)
	}

	_ = mine.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, porttest.MaxDatagram)
	if _, _, err := mine.ReadFromUDPAddrPort(buffer); err != nil {
		t.Fatalf("the caller heard nothing back: %v", err)
	}
}

// deadlineSocket records the write deadline each datagram met.
type deadlineSocket struct {
	net.PacketConn
	mutex    sync.Mutex
	deadline time.Time
	met      []time.Time
}

func (s *deadlineSocket) SetWriteDeadline(deadline time.Time) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.deadline = deadline
	return nil
}

func (s *deadlineSocket) WriteTo(body []byte, _ net.Addr) (int, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.met = append(s.met, s.deadline)
	return len(body), nil
}

type deadlineWay struct {
	namedWay
	socket *deadlineSocket
}

func (w *deadlineWay) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	opened, err := w.namedWay.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}
	w.socket.PacketConn = opened
	return w.socket, nil
}

func TestADatagramIsWrittenUnderADeadline(t *testing.T) {
	way := &deadlineWay{socket: &deadlineSocket{}}
	association := newAssociation(context.Background(), &Server{Policy: Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, Tunnel: way}, nil, nil)
	defer association.close()
	where := Target{Address: netip.MustParseAddr("192.0.2.1"), Port: 53}

	chosen, err := association.prepare(t.Context(), where)
	if err != nil {
		t.Fatalf("the destination was not made ready: %v", err)
	}
	association.send(chosen, where, []byte("query"))

	way.socket.mutex.Lock()
	defer way.socket.mutex.Unlock()
	if len(way.socket.met) != 1 {
		t.Fatalf("%d datagrams were written, want 1", len(way.socket.met))
	}
	if left := time.Until(way.socket.met[0]); left <= 0 || left > 2*proxyport.OpenTimeout {
		t.Errorf("the write met a deadline %v away, want one within %v", left, 2*proxyport.OpenTimeout)
	}
}

func TestANameThatDidNotResolveIsNotAskedForEveryDatagram(t *testing.T) {
	way := &namedWay{silent: true}
	association := newAssociation(context.Background(), &Server{
		Policy: Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}},
		Tunnel: way,
	}, nil, nil)
	named := Target{Name: "nowhere.example", Port: 53}

	if _, err := association.route(named); err == nil {
		t.Fatal("a name nothing answered for was routed")
	}
	asked := way.lookups()
	if asked != 1 {
		t.Errorf("the name was asked %d times for one datagram, want once", asked)
	}
	for range 5 {
		if _, err := association.route(named); err == nil {
			t.Fatal("a name nothing answered for was routed")
		}
	}
	if again := way.lookups(); again != asked {
		t.Errorf("the name was asked %d more times, want none", again-asked)
	}
}

func TestAConnectGoesTheWayTheRuleAboutTheNameChose(t *testing.T) {
	far := porttest.EchoServer(t)
	tunnel := &namedWay{to: far}
	bypass := &namedWay{to: far}
	policy := Policy{Names: dnsroute.NameRules([]dnsroute.Rule{
		{Kind: dnsroute.KindZone, Value: "example.com", Direction: dnsroute.DirectionBypass},
	}, dnsroute.DirectionTunnel)}
	server := serverOn(t, policy, tunnel, bypass)

	response, connection, reader := porttest.HTTP(t, server.Address(),
		"CONNECT files.example.com:443 HTTP/1.1\r\nProxy-Authorization: "+porttest.Basic("user", "secret")+"\r\n\r\n")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}
	if _, err := connection.Write([]byte("hello")); err != nil {
		t.Fatalf("nothing was sent: %v", err)
	}
	echoed := make([]byte, 5)
	if _, err := io.ReadFull(reader, echoed); err != nil || string(echoed) != "hello" {
		t.Fatalf("the flow came back as %q: %v", echoed, err)
	}

	if len(bypass.targets()) != 1 || len(tunnel.targets()) != 0 {
		t.Fatalf("the flow went to the wrong way out: tunnel %v, bypass %v", tunnel.targets(), bypass.targets())
	}
	if asked := bypass.targets()[0]; asked.Name != "files.example.com" || asked.Port != 443 {
		t.Errorf("the way out was asked for %v, want the name", asked)
	}
	if volume := server.Volume(); volume.Sent != 5 || volume.Received != 5 {
		t.Errorf("volume = %d out, %d in, want five each way", volume.Sent, volume.Received)
	}
}

func TestARefusedNameIsForbiddenOverHTTP(t *testing.T) {
	policy := Policy{Names: dnsroute.NameRules([]dnsroute.Rule{
		{Kind: dnsroute.KindDomain, Value: "ads.example.com", Direction: dnsroute.DirectionBlock},
	}, dnsroute.DirectionTunnel)}
	tunnel := &namedWay{to: porttest.EchoServer(t)}
	server := serverOn(t, policy, tunnel, nil)

	response, _, _ := porttest.HTTP(t, server.Address(),
		"CONNECT ads.example.com:443 HTTP/1.1\r\nProxy-Authorization: "+porttest.Basic("user", "secret")+"\r\n\r\n")

	if response.StatusCode != http.StatusForbidden {
		t.Errorf("the refused name was answered %d, want 403", response.StatusCode)
	}
	if len(tunnel.targets()) != 0 {
		t.Errorf("a refused flow still reached a way out: %v", tunnel.targets())
	}
}

var (
	allowedAddress = netip.MustParseAddr("198.51.100.7")
	refusedAddress = netip.MustParseAddr("203.0.113.9")
	bypassAddress  = netip.MustParseAddr("192.0.2.4")
)

func dialledAddresses(way *namedWay) []netip.Addr {
	var addresses []netip.Addr
	for _, target := range way.targets() {
		addresses = append(addresses, target.Address)
	}
	return addresses
}

func TestARefusedAddressOfANameIsNeverDialled(t *testing.T) {
	tunnel := &namedWay{
		to:      porttest.EchoServer(t),
		answers: []netip.Addr{allowedAddress, refusedAddress},
		dead:    []netip.Addr{allowedAddress},
	}
	policy := Policy{
		Names:   dnsroute.Rules{Default: dnsroute.DirectionTunnel},
		Refused: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	}
	server := serverOn(t, policy, tunnel, nil)

	_, code := porttest.Speak(t, server.Address(), "user", "secret", Target{Name: "cdn.example.com", Port: 443})

	if code == socks5.ReplySucceeded {
		t.Error("the flow got through by the address the rules refuse")
	}
	if dialled := dialledAddresses(tunnel); !slices.Equal(dialled, []netip.Addr{allowedAddress}) {
		t.Errorf("dialled %v, want the address the rules were asked about alone", dialled)
	}
}

func TestAHeldAddressOfANameIsDialledOnTheOtherPortsAlone(t *testing.T) {
	far := porttest.EchoServer(t)
	names := dnsroute.Rules{Default: dnsroute.DirectionTunnel}
	held := []flowcond.Refusal{{
		Prefix: netip.PrefixFrom(refusedAddress, 32),
		When:   flowcond.Condition{Ports: "443"},
	}}
	second := netip.MustParseAddr("192.0.2.5")
	for _, test := range []struct {
		about          string
		policy         Policy
		tunnel, bypass *namedWay
		port           uint16
		want           []netip.Addr
	}{
		{
			"the port the rule holds", Policy{Names: names, Held: held},
			&namedWay{to: far, answers: []netip.Addr{allowedAddress, refusedAddress}, dead: []netip.Addr{allowedAddress, refusedAddress}}, nil,
			443, []netip.Addr{allowedAddress},
		},
		{
			"another port", Policy{Names: names, Held: held},
			&namedWay{to: far, answers: []netip.Addr{allowedAddress, refusedAddress}, dead: []netip.Addr{allowedAddress, refusedAddress}}, nil,
			80, []netip.Addr{allowedAddress, refusedAddress},
		},
		{
			"what the other side answered", Policy{Names: names, Held: held,
				Bypass: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.PrefixFrom(refusedAddress, 32)}},
			&namedWay{to: far, answers: []netip.Addr{bypassAddress}},
			&namedWay{to: far, answers: []netip.Addr{refusedAddress, second}},
			443, []netip.Addr{second},
		},
		{
			"nothing else on the other side", Policy{Names: names, Held: held,
				Bypass: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.PrefixFrom(refusedAddress, 32)}},
			&namedWay{to: far, answers: []netip.Addr{bypassAddress}},
			&namedWay{to: far, answers: []netip.Addr{refusedAddress}},
			443, []netip.Addr{bypassAddress},
		},
	} {
		server := serverOn(t, test.policy, test.tunnel, test.bypass)

		_, _ = porttest.Speak(t, server.Address(), "user", "secret", Target{Name: "cdn.example.com", Port: test.port})

		leaving := test.tunnel
		if test.bypass != nil {
			leaving = test.bypass
		}
		if dialled := dialledAddresses(leaving); !slices.Equal(dialled, test.want) {
			t.Errorf("%s: dialled %v, want %v", test.about, dialled, test.want)
		}
	}
}

func TestADeadFirstAddressGivesWayToTheNext(t *testing.T) {
	second := netip.MustParseAddr("198.51.100.8")
	tunnel := &namedWay{
		to:      porttest.EchoServer(t),
		answers: []netip.Addr{allowedAddress, second},
		dead:    []netip.Addr{allowedAddress},
	}
	policy := Policy{
		Names:   dnsroute.Rules{Default: dnsroute.DirectionTunnel},
		Refused: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	}
	server := serverOn(t, policy, tunnel, nil)

	_, code := porttest.Speak(t, server.Address(), "user", "secret", Target{Name: "cdn.example.com", Port: 443})

	if code != socks5.ReplySucceeded {
		t.Fatalf("the flow was answered %d, want success through the second address", code)
	}
	if dialled := dialledAddresses(tunnel); !slices.Equal(dialled, []netip.Addr{allowedAddress, second}) {
		t.Errorf("dialled %v, want both in order", dialled)
	}
}

func TestAFlowThatChangedSidesIsDialledWhereTheRulesSendIt(t *testing.T) {
	far := porttest.EchoServer(t)
	tunnel := &namedWay{to: far, answers: []netip.Addr{bypassAddress}}
	bypass := &namedWay{to: far, answers: []netip.Addr{allowedAddress}}
	policy := Policy{
		Names:  dnsroute.Rules{Default: dnsroute.DirectionTunnel},
		Bypass: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	}
	server := serverOn(t, policy, tunnel, bypass)

	_, code := porttest.Speak(t, server.Address(), "user", "secret", Target{Name: "local.example.com", Port: 443})

	if code != socks5.ReplySucceeded {
		t.Fatalf("the flow was answered %d, want success", code)
	}
	// The node nearest the other side would go back into the tunnel by the rules.
	if dialled := dialledAddresses(bypass); !slices.Equal(dialled, []netip.Addr{bypassAddress}) {
		t.Errorf("past the tunnel dialled %v, want the address that decided the side", dialled)
	}
	if len(tunnel.targets()) != 0 {
		t.Errorf("the flow also went into the tunnel: %v", tunnel.targets())
	}
}

func TestANameNothingAnsweredForIsRefusedWhereAddressRulesAct(t *testing.T) {
	tunnel := &namedWay{to: porttest.EchoServer(t), silent: true}
	policy := Policy{
		Names:   dnsroute.Rules{Default: dnsroute.DirectionTunnel},
		Refused: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	}
	server := serverOn(t, policy, tunnel, nil)

	_, code := porttest.Speak(t, server.Address(), "user", "secret", Target{Name: "nothing.invalid", Port: 443})

	if code == socks5.ReplySucceeded || len(tunnel.targets()) != 0 {
		t.Errorf("answered %d after dialling %v, want no dial past rules nobody asked", code, tunnel.targets())
	}
}

func TestANewPolicyDecidesTheNextFlowOnAnOpenPort(t *testing.T) {
	far := porttest.EchoServer(t)
	tunnel := &namedWay{to: far}
	bypass := &namedWay{to: far}
	office := netip.MustParsePrefix("192.168.1.0/24")
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, tunnel, bypass)
	host := Target{Address: netip.MustParseAddr("192.168.1.5"), Port: 443}

	if _, code := porttest.Speak(t, server.Address(), "user", "secret", host); code != socks5.ReplySucceeded {
		t.Fatalf("the first flow was answered %d, want success", code)
	}
	server.SetPolicy(Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}, Bypass: []netip.Prefix{office}})
	if _, code := porttest.Speak(t, server.Address(), "user", "secret", host); code != socks5.ReplySucceeded {
		t.Fatalf("the second flow was answered %d, want success", code)
	}

	if len(tunnel.targets()) != 1 || len(bypass.targets()) != 1 {
		t.Errorf("tunnel %v, bypass %v; want the flow before the change in the tunnel, the one after past it",
			tunnel.targets(), bypass.targets())
	}
}

// Every read must be one whole policy. Each sends the two hosts opposite ways,
// so a read with the tunnel half of one and the bypass half of the other sends
// them the same way, which needs no race detector to see.
func TestAPolicyReadWhileAnotherIsSetIsOneOfTheTwoWhole(t *testing.T) {
	first, second := netip.MustParseAddr("10.1.0.1"), netip.MustParseAddr("10.2.0.1")
	ones := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}
	others := []netip.Prefix{netip.MustParsePrefix("10.2.0.0/16")}
	into := Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionBlock}, Tunnel: ones, Bypass: others}
	past := Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionBlock}, Tunnel: others, Bypass: ones}
	server := &Server{Policy: into}
	server.SetPolicy(into)

	stop := make(chan struct{})
	var swaps sync.WaitGroup
	swaps.Add(1)
	go func() {
		defer swaps.Done()
		for turn := 0; ; turn++ {
			select {
			case <-stop:
				return
			default:
			}
			if turn%2 == 0 {
				server.SetPolicy(past)
			} else {
				server.SetPolicy(into)
			}
		}
	}()

	seen := map[dnsroute.Direction]int{}
	var readers sync.WaitGroup
	var mutex sync.Mutex
	// Past the fixed count the readers go on until both policies were read, a two-core runner may not have scheduled the swapper.
	bothRead := func() bool {
		mutex.Lock()
		defer mutex.Unlock()
		return seen[dnsroute.DirectionTunnel] > 0 && seen[dnsroute.DirectionBypass] > 0
	}
	deadline := time.Now().Add(10 * time.Second)
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for read := 0; read < 20000 || (!bothRead() && time.Now().Before(deadline)); read++ {
				policy := server.CurrentPolicy()
				one, other := policy.ForAddress(first), policy.ForAddress(second)
				mutex.Lock()
				seen[one]++
				if one == other {
					seen["torn"]++
				}
				mutex.Unlock()
			}
		}()
	}
	readers.Wait()
	close(stop)
	swaps.Wait()

	if seen["torn"] > 0 {
		t.Errorf("%d reads mixed the two policies", seen["torn"])
	}
	if seen[dnsroute.DirectionTunnel] == 0 || seen[dnsroute.DirectionBypass] == 0 {
		t.Errorf("reads saw %v, want both policies in turn", seen)
	}
}
