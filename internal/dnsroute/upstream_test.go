package dnsroute

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/miekg/dns"
	"verqis.local/netkit/dnspad"
	"verqis.local/netkit/dnswire"
	"verqis.local/netkit/doh"
)

// Short, so a mute resolver costs a test a fraction of a second.
const testTimeout = 300 * time.Millisecond

// selfSigned issues a certificate for literal addresses, as public resolvers carry.
func selfSigned(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	return selfSignedWith(t, func(*x509.Certificate) {})
}

func selfSignedWith(t *testing.T, change func(template *x509.Certificate)) (tls.Certificate, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("no key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "verqis test resolver"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	change(&template)
	raw, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("no certificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatalf("unreadable certificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{raw},
		PrivateKey:  key,
		Leaf:        parsed,
	}, parsed
}

// answerTo replies with one address, so a test can tell which resolver answered,
// and pads the reply to a question that came with an OPT record, as RFC 8467
// asks of a resolver.
func answerTo(request *dns.Msg, address string) *dns.Msg {
	response := new(dns.Msg)
	response.SetReply(request)
	if asked := request.IsEdns0(); asked != nil {
		response.SetEdns0(asked.UDPSize(), false)
		option := response.IsEdns0()
		option.Option = append(option.Option, &dns.EDNS0_PADDING{Padding: make([]byte, 16)})
	}
	response.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{
			Name:   request.Question[0].Name,
			Rrtype: dns.TypeA,
			Class:  dns.ClassINET,
			Ttl:    60,
		},
		A: net.ParseIP(address),
	}}
	return response
}

// fakeResolver is one encrypted resolver: its address, connections and answers.
type fakeResolver struct {
	address     string
	connections atomic.Int64
	questions   atomic.Int64
	// asked is the length of the last question on the wire.
	asked atomic.Int64
}

// startTLSResolver is DNS over TLS: the ordinary TCP conversation inside TLS.
func startTLSResolver(t *testing.T, certificate tls.Certificate, answer string, mute bool) *fakeResolver {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port: %v", err)
	}
	resolver := &fakeResolver{address: listener.Addr().String()}
	counted := &countingListener{Listener: listener, resolver: resolver}

	server := &dns.Server{
		Listener: tls.NewListener(counted, &tls.Config{
			Certificates: []tls.Certificate{certificate},
		}),
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			resolver.questions.Add(1)
			if packed, err := request.Pack(); err == nil {
				resolver.asked.Store(int64(len(packed)))
			}
			if mute {
				return
			}
			_ = writer.WriteMsg(answerTo(request, answer))
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return resolver
}

type countingListener struct {
	net.Listener
	resolver *fakeResolver
}

func (l *countingListener) Accept() (net.Conn, error) {
	connection, err := l.Listener.Accept()
	if err == nil {
		l.resolver.connections.Add(1)
	}
	return connection, err
}

// startHTTPSResolver is DNS over HTTPS: the same message as the body of a POST.
func startHTTPSResolver(t *testing.T, answer string, mute bool) (*fakeResolver, *x509.Certificate) {
	t.Helper()

	resolver := &fakeResolver{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(
		func(writer http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodPost || request.URL.Path != doh.Path {
				writer.WriteHeader(http.StatusNotFound)
				return
			}
			if request.Header.Get("Content-Type") != doh.MediaType {
				writer.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			resolver.questions.Add(1)
			if mute {
				// A resolver that accepts and never answers.
				<-request.Context().Done()
				return
			}

			body, err := io.ReadAll(io.LimitReader(request.Body, dns.MaxMsgSize))
			if err != nil {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			question := new(dns.Msg)
			if err := question.Unpack(body); err != nil {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			resolver.asked.Store(int64(len(body)))
			packed, err := answerTo(question, answer).Pack()
			if err != nil {
				writer.WriteHeader(http.StatusInternalServerError)
				return
			}
			writer.Header().Set("Content-Type", doh.MediaType)
			_, _ = writer.Write(packed)
		}))
	server.EnableHTTP2 = true
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			resolver.connections.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	resolver.address = server.Listener.Addr().String()
	return resolver, server.Certificate()
}

// startQUICResolver is DNS over QUIC: a length-prefixed message per stream.
func startQUICResolver(t *testing.T, certificate tls.Certificate, answer string, mute bool) *fakeResolver {
	t.Helper()

	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{quicALPN},
	}, &quic.Config{MaxIdleTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("no local port: %v", err)
	}
	resolver := &fakeResolver{address: listener.Addr().String()}

	done := make(chan struct{})
	go func() {
		for {
			connection, err := listener.Accept(context.Background())
			if err != nil {
				close(done)
				return
			}
			resolver.connections.Add(1)
			go serveQUIC(connection, resolver, answer, mute)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	return resolver
}

func serveQUIC(connection *quic.Conn, resolver *fakeResolver, answer string, mute bool) {
	for {
		stream, err := connection.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = stream.Close() }()

			var length uint16
			if binary.Read(stream, binary.BigEndian, &length) != nil {
				return
			}
			body := make([]byte, length)
			if _, err := io.ReadFull(stream, body); err != nil {
				return
			}
			question := new(dns.Msg)
			if question.Unpack(body) != nil {
				return
			}
			resolver.questions.Add(1)
			resolver.asked.Store(int64(length))
			if mute {
				// Held open: a closed stream is an answer of sorts.
				<-connection.Context().Done()
				return
			}
			packed, err := answerTo(question, answer).Pack()
			if err != nil {
				return
			}
			framed := make([]byte, 2+len(packed))
			binary.BigEndian.PutUint16(framed, uint16(len(packed)))
			copy(framed[2:], packed)
			_, _ = stream.Write(framed)
		}()
	}
}

// serverOverTransport is a session resolver with encrypted servers pointed at the
// fakes, built without Listen.
func serverOverTransport(
	t *testing.T, transport Transport, roots *x509.CertPool, addresses ...string,
) *Server {
	t.Helper()

	encrypted, err := newExchanger(transport, roots, testTimeout, nil)
	if err != nil {
		t.Fatalf("no exchanger for %s: %v", transport, err)
	}
	servers := make([]upstreamAddress, 0, len(addresses))
	for _, address := range addresses {
		servers = append(servers, upstreamAddress{address: address, encrypted: true})
	}

	server := &Server{
		observer:  NewObserver(Rules{Default: DirectionTunnel}, newFakeRouter(), nil, nil),
		upstream:  Upstream{Transport: transport},
		servers:   servers,
		client:    &dns.Client{Timeout: testTimeout},
		encrypted: encrypted,
		stopped:   make(chan struct{}),
	}
	t.Cleanup(server.Close)
	return server
}

// encryptedCase is one transport with an answering and a mute resolver.
type encryptedCase struct {
	transport Transport
	roots     *x509.CertPool
	answering *fakeResolver
	mute      *fakeResolver
}

func encryptedCases(t *testing.T, answer string) []encryptedCase {
	t.Helper()

	certificate, own := selfSigned(t)
	https, httpsCertificate := startHTTPSResolver(t, answer, false)
	muteHTTPS, muteHTTPSCertificate := startHTTPSResolver(t, answer, true)

	// One pool of roots for all of them, as a session has.
	roots := x509.NewCertPool()
	for _, trusted := range []*x509.Certificate{own, httpsCertificate, muteHTTPSCertificate} {
		roots.AddCert(trusted)
	}

	return []encryptedCase{
		{
			transport: TransportTLS,
			roots:     roots,
			answering: startTLSResolver(t, certificate, answer, false),
			mute:      startTLSResolver(t, certificate, answer, true),
		},
		{
			transport: TransportHTTPS,
			roots:     roots,
			answering: https,
			mute:      muteHTTPS,
		},
		{
			transport: TransportQUIC,
			roots:     roots,
			answering: startQUICResolver(t, certificate, answer, false),
			mute:      startQUICResolver(t, certificate, answer, true),
		},
	}
}

func TestAQuestionGoesOutOverTheTransportChosen(t *testing.T) {
	for _, chosen := range encryptedCases(t, "203.0.113.7") {
		t.Run(string(chosen.transport), func(t *testing.T) {
			server := serverOverTransport(t,
				chosen.transport, chosen.roots, chosen.answering.address)

			request := new(dns.Msg)
			request.SetQuestion(dns.Fqdn("www.example.com"), dns.TypeA)
			request.Id = 4242

			writer := &recordingWriter{}
			server.handle(writer, request)

			answer := writer.written
			if answer == nil || answer.Rcode != dns.RcodeSuccess || len(answer.Answer) == 0 {
				t.Fatalf("no answer came back: %v", answer)
			}
			if got := answer.Answer[0].(*dns.A).A.String(); got != "203.0.113.7" {
				t.Errorf("answered %s, want the address of the resolver asked", got)
			}
			if answer.Id != 4242 {
				t.Errorf("the answer carries id %d, want the one asked with", answer.Id)
			}
			if chosen.answering.questions.Load() != 1 {
				t.Errorf("the resolver was asked %d times, want once",
					chosen.answering.questions.Load())
			}
		})
	}
}

func TestAQuestionLeavesPaddedAndTheStubGetsNoOptionItNeverSent(t *testing.T) {
	for _, chosen := range encryptedCases(t, "203.0.113.7") {
		t.Run(string(chosen.transport), func(t *testing.T) {
			server := serverOverTransport(t,
				chosen.transport, chosen.roots, chosen.answering.address)

			request := new(dns.Msg)
			request.SetQuestion(dns.Fqdn("www.example.com"), dns.TypeA)

			writer := &recordingWriter{}
			server.handle(writer, request)

			if asked := chosen.answering.asked.Load(); asked%dnspad.Block != 0 {
				t.Errorf("the question left %d bytes long, want a multiple of %d", asked, dnspad.Block)
			}
			answer := writer.written
			if answer == nil || len(answer.Answer) == 0 {
				t.Fatalf("no answer came back: %v", answer)
			}
			if answer.IsEdns0() != nil {
				t.Errorf("the stub got an OPT record it never sent: %v", answer.Extra)
			}
		})
	}
}

func TestASecondQuestionReusesTheConnection(t *testing.T) {
	for _, chosen := range encryptedCases(t, "203.0.113.7") {
		t.Run(string(chosen.transport), func(t *testing.T) {
			server := serverOverTransport(t,
				chosen.transport, chosen.roots, chosen.answering.address)

			answerFor(t, server, "www.example.com")
			answerFor(t, server, "files.example.com")

			if got := chosen.answering.connections.Load(); got != 1 {
				t.Errorf("%d connections for two questions, want one", got)
			}
		})
	}
}

func TestResetUpstreamDropsWhatWasHeld(t *testing.T) {
	for _, chosen := range encryptedCases(t, "203.0.113.7") {
		t.Run(string(chosen.transport), func(t *testing.T) {
			server := serverOverTransport(t,
				chosen.transport, chosen.roots, chosen.answering.address)

			answerFor(t, server, "www.example.com")
			server.ResetUpstream()
			answerFor(t, server, "files.example.com")

			if got := chosen.answering.connections.Load(); got != 2 {
				t.Errorf("%d connections across a reset, want a second one", got)
			}
		})
	}
}

func TestTheSecondServerIsAskedOverTheSameTransport(t *testing.T) {
	for _, chosen := range encryptedCases(t, "203.0.113.7") {
		t.Run(string(chosen.transport), func(t *testing.T) {
			server := serverOverTransport(t, chosen.transport, chosen.roots,
				chosen.mute.address, chosen.answering.address)

			if got := answerFor(t, server, "www.example.com"); got != "203.0.113.7" {
				t.Errorf("answered %s, want the second server of the pair", got)
			}
			if chosen.mute.questions.Load() == 0 {
				t.Error("the first server of the pair was never asked")
			}
		})
	}
}

func TestWithBothServersQuietTheAnswerIsARefusal(t *testing.T) {
	for _, chosen := range encryptedCases(t, "203.0.113.7") {
		t.Run(string(chosen.transport), func(t *testing.T) {
			server := serverOverTransport(t, chosen.transport, chosen.roots,
				chosen.mute.address, chosen.mute.address)

			began := time.Now()
			answer := ask(server, "www.example.com")
			if answer == nil || answer.Rcode != dns.RcodeServerFailure {
				t.Fatalf("rcode %v, want a server failure", answer)
			}
			// Two timeouts, one retry of a kept connection and slack.
			if waited := time.Since(began); waited > 6*testTimeout {
				t.Errorf("waited %s for a refusal, want a few timeouts", waited)
			}
		})
	}
}

func TestNothingIsKeptAfterAFailedQuestion(t *testing.T) {
	certificate, trusted := selfSigned(t)
	roots := x509.NewCertPool()
	roots.AddCert(trusted)
	mute := startTLSResolver(t, certificate, "203.0.113.7", true)

	server := serverOverTransport(t, TransportTLS, roots, mute.address)
	if answer := ask(server, "www.example.com"); answer.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %d, want a server failure", answer.Rcode)
	}

	pool, ok := server.encrypted.(*tlsExchanger)
	if !ok {
		t.Fatalf("the TLS transport is a %T", server.encrypted)
	}
	if kept, ok, _ := pool.idle.Take(mute.address); ok {
		_ = kept.Close()
		t.Error("a connection was kept after a failure")
	}
}

func TestAQuestionLeftUnansweredKeepsTheQUICConnection(t *testing.T) {
	certificate, trusted := selfSigned(t)
	roots := x509.NewCertPool()
	roots.AddCert(trusted)
	mute := startQUICResolver(t, certificate, "203.0.113.7", true)

	server := serverOverTransport(t, TransportQUIC, roots, mute.address)
	ask(server, "www.example.com")
	ask(server, "files.example.com")

	if got := mute.connections.Load(); got != 1 {
		t.Errorf("%d connections for two unanswered questions, want the one they share", got)
	}
}

func TestAnEncryptedAddressIsNeverAskedInTheOpen(t *testing.T) {
	upstream := startUpstream(t, "203.0.113.9")
	server := &Server{
		observer: NewObserver(Rules{Default: DirectionTunnel}, newFakeRouter(), nil, nil),
		servers:  []upstreamAddress{{address: upstream.address, encrypted: true}},
		client:   &dns.Client{Timeout: testTimeout},
		stopped:  make(chan struct{}),
	}

	if answer := ask(server, "www.example.com"); answer.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %d, want a server failure", answer.Rcode)
	}
	if names := upstream.names(); len(names) != 0 {
		t.Errorf("the open resolver was asked %v", names)
	}
}

// The server's Tor sees an onion name only in an open datagram inside the
// tunnel, whatever the transport, rule or direction says for other names.
func TestAnOnionNameIsAskedInTheOpenThroughTheTunnel(t *testing.T) {
	inside := startUpstream(t, "100.127.0.9")
	network := startUpstream(t, "203.0.113.7")
	server := &Server{
		observer: NewObserver(NameRules([]Rule{
			{Kind: KindZone, Value: "onion", Direction: DirectionBypass},
		}, DirectionTunnel), newFakeRouter(), nil, nil),
		upstream: Upstream{
			Servers: []string{inside.address},
			Rules:   NameResolvers([]ResolverRule{{Kind: KindZone, Value: "onion", Resolver: netip.MustParseAddr("9.9.9.9")}}),
			Local:   true,
		},
		servers: []upstreamAddress{{address: inside.address, encrypted: true}},
		client:  &dns.Client{Timeout: testTimeout},
		local:   []upstreamAddress{{address: network.address, local: true}},
		stopped: make(chan struct{}),
	}

	answer := ask(server, "Site.ONION")
	if answer == nil || answer.Rcode != dns.RcodeSuccess || len(answer.Answer) == 0 {
		t.Fatalf("the onion name was not answered: %v", answer)
	}
	if got := answer.Answer[0].(*dns.A).A.String(); got != "100.127.0.9" {
		t.Errorf("answered %s, want the config's server in the open", got)
	}
	if names := network.names(); len(names) != 0 {
		t.Errorf("the network's resolver was asked %v", names)
	}
}

// A zone the session names is caught by the server the same way, and the zone
// alone: a name outside it keeps the transport.
func TestANamedZoneIsAskedInTheOpenThroughTheTunnel(t *testing.T) {
	inside := startUpstream(t, "104.18.32.47")
	network := startUpstream(t, "203.0.113.7")
	server := &Server{
		observer: NewObserver(NameRules([]Rule{
			{Kind: KindZone, Value: "chatgpt.com", Direction: DirectionBypass},
		}, DirectionTunnel), newFakeRouter(), nil, nil),
		upstream: Upstream{
			Servers:   []string{inside.address},
			Rules:     NameResolvers([]ResolverRule{{Kind: KindZone, Value: "chatgpt.com", Resolver: netip.MustParseAddr("9.9.9.9")}}),
			InTheOpen: dnswire.NewInTheOpen([]string{"chatgpt.com"}),
			Local:     true,
		},
		servers: []upstreamAddress{{address: inside.address, encrypted: true}},
		client:  &dns.Client{Timeout: testTimeout},
		local:   []upstreamAddress{{address: network.address, local: true}},
		stopped: make(chan struct{}),
	}

	answer := ask(server, "CDN.chatgpt.com")
	if answer == nil || answer.Rcode != dns.RcodeSuccess || len(answer.Answer) == 0 {
		t.Fatalf("the named zone was not answered: %v", answer)
	}
	if got := answer.Answer[0].(*dns.A).A.String(); got != "104.18.32.47" {
		t.Errorf("answered %s, want the config's server in the open", got)
	}
	if names := network.names(); len(names) != 0 {
		t.Errorf("the network's resolver was asked %v", names)
	}
	if answer := ask(server, "www.example.com"); answer.Rcode != dns.RcodeServerFailure {
		t.Errorf("a name outside the zone was asked in the open: rcode %d", answer.Rcode)
	}
}

// A stub asks again over a stream after a truncated datagram, and the server's
// interception still sees a datagram only: one with more room.
func TestAnOnionNameAskedOverAStreamGetsADatagramWithMoreRoom(t *testing.T) {
	connection, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port: %v", err)
	}
	var offered []int
	var mutex sync.Mutex
	upstream := &dns.Server{
		PacketConn: connection,
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			size := dns.MinMsgSize
			if option := request.IsEdns0(); option != nil {
				size = int(option.UDPSize())
			}
			mutex.Lock()
			offered = append(offered, size)
			mutex.Unlock()
			response := answerTo(request, "100.127.0.1")
			for index := 2; index < 62; index++ {
				response.Answer = append(response.Answer, answerTo(request, net.IPv4(100, 127, 0, byte(index)).String()).Answer...)
			}
			response.Truncate(size)
			_ = writer.WriteMsg(response)
		}),
	}
	go func() { _ = upstream.ActivateAndServe() }()
	t.Cleanup(func() { _ = upstream.Shutdown() })
	server := &Server{
		observer: NewObserver(Rules{Default: DirectionTunnel}, newFakeRouter(), nil, nil),
		upstream: Upstream{Servers: []string{connection.LocalAddr().String()}},
		client:   &dns.Client{Timeout: testTimeout},
		stopped:  make(chan struct{}),
	}

	request := new(dns.Msg)
	request.SetQuestion("site.onion.", dns.TypeA)
	stream := &streamWriter{}
	server.handle(stream, request)

	answer := stream.written
	if answer == nil || answer.Truncated || len(answer.Answer) != 61 {
		t.Fatalf("the stream question was answered %v, want every address", answer)
	}
	if answer.IsEdns0() != nil {
		t.Error("the answer carries an OPT record the stub did not send")
	}
	datagram := &recordingWriter{}
	server.handle(datagram, request)
	if datagram.written == nil || !datagram.written.Truncated {
		t.Errorf("the datagram question was answered %v, want it truncated", datagram.written)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if !slices.Equal(offered, []int{dns.MinMsgSize, widerDatagram, dns.MinMsgSize}) {
		t.Errorf("the upstream was offered %v", offered)
	}
}

func TestAnEncryptedAnswerTooLargeForADatagramIsTruncated(t *testing.T) {
	certificate, own := selfSigned(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Fatalf("no local port: %v", err)
	}
	wide := &dns.Server{
		Listener: listener,
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			response := answerTo(request, "203.0.113.1")
			for index := 2; index < 66; index++ {
				response.Answer = append(response.Answer, answerTo(request, net.IPv4(203, 0, 113, byte(index)).String()).Answer...)
			}
			_ = writer.WriteMsg(response)
		}),
	}
	go func() { _ = wide.ActivateAndServe() }()
	t.Cleanup(func() { _ = wide.Shutdown() })
	roots := x509.NewCertPool()
	roots.AddCert(own)
	server := serverOverTransport(t, TransportTLS, roots, listener.Addr().String())

	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn("www.example.com"), dns.TypeA)
	writer := &recordingWriter{}
	server.handle(writer, request)

	answer := writer.written
	if answer == nil || len(answer.Answer) == 0 {
		t.Fatalf("no answer came back: %v", answer)
	}
	if !answer.Truncated || answer.Len() > dns.MinMsgSize {
		t.Errorf("a %d-byte answer went to a datagram asker, truncated %v", answer.Len(), answer.Truncated)
	}
}

func TestAQuestionThatMetAResetKeepsNoConnectionOutsideIt(t *testing.T) {
	certificate, own := selfSigned(t)
	resolver := startQUICResolver(t, certificate, "203.0.113.7", false)
	roots := x509.NewCertPool()
	roots.AddCert(own)
	exchanger := newQUICExchanger(roots, testTimeout, nil)

	passed := exchanger.upstreamFor(resolver.address)
	exchanger.reset()
	if _, _, err := passed.connect(context.Background(), exchanger, resolver.address); !errors.Is(err, errRetired) {
		t.Errorf("an upstream the reset passed connected with %v", err)
	}

	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn("www.example.com"), dns.TypeA)
	if _, err := exchanger.exchange(context.Background(), request, resolver.address); err != nil {
		t.Fatalf("the question after the reset went unanswered: %v", err)
	}
	exchanger.close()
	if _, err := exchanger.exchange(context.Background(), request, resolver.address); err == nil {
		t.Error("a closed exchanger still answered")
	}
	if got := resolver.connections.Load(); got != 1 {
		t.Errorf("%d connections, want the one the open exchanger made", got)
	}
}

// A resolver closes a connection it has not heard on for a while. One kept
// past that would cost the next question a timeout.
func TestAKeptTLSConnectionIsNotReusedPastItsIdleTime(t *testing.T) {
	certificate, trusted := selfSigned(t)
	roots := x509.NewCertPool()
	roots.AddCert(trusted)
	resolver := startTLSResolver(t, certificate, "203.0.113.7", false)
	exchanger := newTLSExchanger(roots, testTimeout, nil)
	defer exchanger.close()
	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn("www.example.com"), dns.TypeA)

	for range 2 {
		if _, err := exchanger.exchange(context.Background(), request, resolver.address); err != nil {
			t.Fatalf("the question went unanswered: %v", err)
		}
	}
	if got := resolver.connections.Load(); got != 1 {
		t.Fatalf("%d connections for two questions in a row, want the kept one reused", got)
	}

	exchanger.idle.Idle = time.Millisecond
	if _, err := exchanger.exchange(context.Background(), request, resolver.address); err != nil {
		t.Fatalf("the question went unanswered: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	if _, err := exchanger.exchange(context.Background(), request, resolver.address); err != nil {
		t.Fatalf("the question after the idle time went unanswered: %v", err)
	}
	if got := resolver.connections.Load(); got != 2 {
		t.Errorf("%d connections, want a fresh one after the kept one outwaited its idle time", got)
	}
}

// closeNoted is one end of a pipe that says whether anything closed it.
type closeNoted struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeNoted) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// The answer and the end of the question's time race. A connection the end has
// started to close must not come back as one that answered, or the pool keeps it.
func TestAnAnswerRacingTheEndOfItsTimeIsNotTakenAsAWholeExchange(t *testing.T) {
	for attempt := range 200 {
		near, far := net.Pipe()
		noted := &closeNoted{Conn: near}
		ctx, cancel := context.WithCancel(context.Background())
		answered := make(chan struct{})
		go func() {
			defer close(answered)
			server := &dns.Conn{Conn: far}
			question, err := server.ReadMsg()
			if err != nil {
				return
			}
			// The pipe hands the answer over as it is read, so this lands just after.
			_ = server.WriteMsg(new(dns.Msg).SetReply(question))
			cancel()
		}()
		request := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)

		_, err := exchangeOver(ctx, &dns.Client{Net: "tcp"}, request, &dns.Conn{Conn: noted})
		<-answered
		time.Sleep(time.Millisecond)

		if err == nil && noted.closed.Load() {
			t.Fatalf("attempt %d: an exchange whose connection was being closed answered as whole", attempt)
		}
		_ = noted.Close()
		_ = far.Close()
	}
}

// The Linux DNS guard tells the service's questions through the tunnel by
// what this control puts on their sockets.
func TestEveryTransportHandsItsSocketsTheControlOfTheUpstream(t *testing.T) {
	for _, chosen := range encryptedCases(t, "203.0.113.7") {
		t.Run(string(chosen.transport), func(t *testing.T) {
			var controlled atomic.Int32
			through := func(string, string, syscall.RawConn) error {
				controlled.Add(1)
				return nil
			}
			exchanger, err := newExchanger(chosen.transport, chosen.roots, testTimeout, through)
			if err != nil {
				t.Fatal(err)
			}
			defer exchanger.close()
			request := new(dns.Msg)
			request.SetQuestion(dns.Fqdn("www.example.com"), dns.TypeA)
			if _, err := exchanger.exchange(context.Background(), request, chosen.answering.address); err != nil {
				t.Fatalf("the question went unanswered: %v", err)
			}
			if controlled.Load() == 0 {
				t.Error("no socket was handed the control")
			}
		})
	}
}

// A network change must not wait out a handshake on the network it left, and a
// question must not wait out a dial it has given up on.
func TestAResetCallsOffAQUICDialStillUnderWay(t *testing.T) {
	hole, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port: %v", err)
	}
	t.Cleanup(func() { _ = hole.Close() })
	address := hole.LocalAddr().String()
	exchanger := newQUICExchanger(x509.NewCertPool(), 5*time.Second, nil)
	t.Cleanup(exchanger.close)

	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn("www.example.com"), dns.TypeA)
	go func() { _, _ = exchanger.exchange(context.Background(), request, address) }()
	attempt := dialUnderWay(t, exchanger.upstreamFor(address))

	impatient, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := exchanger.exchange(impatient, request, address); err == nil {
		t.Fatal("a question answered over a dial that never finished")
	}
	if waited := time.Since(started); waited > time.Second {
		t.Errorf("a question given up on waited %v for another's dial", waited)
	}

	started = time.Now()
	exchanger.reset()
	select {
	case <-attempt.done:
	case <-time.After(time.Second):
		t.Fatal("the reset left the dial on the old network running")
	}
	if waited := time.Since(started); waited > time.Second {
		t.Errorf("the reset waited %v for the dial", waited)
	}
}

// A dial the reset called off failed the old network, not the question, which
// asks again over the new one.
func TestAQuestionWhoseDialAResetCalledOffAsksAgain(t *testing.T) {
	certificate, own := selfSigned(t)
	resolver := startQUICResolver(t, certificate, "203.0.113.7", false)
	roots := x509.NewCertPool()
	roots.AddCert(own)
	address, open := startQUICGate(t, resolver.address)
	exchanger := newQUICExchanger(roots, 5*time.Second, nil)
	t.Cleanup(exchanger.close)

	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn("www.example.com"), dns.TypeA)
	answered := make(chan error, 1)
	go func() {
		_, err := exchanger.exchange(context.Background(), request, address)
		answered <- err
	}()
	dialUnderWay(t, exchanger.upstreamFor(address))

	exchanger.reset()
	open.Store(true)
	select {
	case err := <-answered:
		if err != nil {
			t.Errorf("the question the reset met went unanswered: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the question the reset met never came back")
	}
	if got := resolver.connections.Load(); got != 1 {
		t.Errorf("%d connections, want the one after the reset", got)
	}
}

func dialUnderWay(t *testing.T, upstream *quicUpstream) *quicDial {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		upstream.mutex.Lock()
		attempt := upstream.dialing
		upstream.mutex.Unlock()
		if attempt != nil {
			return attempt
		}
		if time.Now().After(deadline) {
			t.Fatal("the dial never started")
		}
		time.Sleep(time.Millisecond)
	}
}

// startQUICGate drops every datagram until opened, then relays each client to
// the resolver over a socket of its own.
func startQUICGate(t *testing.T, target string) (string, *atomic.Bool) {
	t.Helper()

	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port: %v", err)
	}
	back, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatalf("no resolver address: %v", err)
	}
	open := new(atomic.Bool)
	relays := map[string]net.PacketConn{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 64*1024)
		for {
			size, client, err := front.ReadFrom(buffer)
			if err != nil {
				return
			}
			if !open.Load() {
				continue
			}
			relay, known := relays[client.String()]
			if !known {
				relay, err = net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					continue
				}
				relays[client.String()] = relay
				go func() {
					reply := make([]byte, 64*1024)
					for {
						size, _, err := relay.ReadFrom(reply)
						if err != nil {
							return
						}
						_, _ = front.WriteTo(reply[:size], client)
					}
				}()
			}
			_, _ = relay.WriteTo(buffer[:size], back)
		}
	}()
	t.Cleanup(func() {
		_ = front.Close()
		<-done
		for _, relay := range relays {
			_ = relay.Close()
		}
	})
	return front.LocalAddr().String(), open
}

// startQUICResolverWithANarrowWindow reads no question longer than [longest]
// past its length, so a longer one waits on the window it gives.
func startQUICResolverWithANarrowWindow(
	t *testing.T, certificate tls.Certificate, answer string, longest uint16, held chan<- struct{},
) *fakeResolver {
	t.Helper()

	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{quicALPN},
	}, &quic.Config{MaxIdleTimeout: 5 * time.Second, InitialStreamReceiveWindow: 1024, MaxStreamReceiveWindow: 1024})
	if err != nil {
		t.Fatalf("no local port: %v", err)
	}
	resolver := &fakeResolver{address: listener.Addr().String()}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			resolver.connections.Add(1)
			go func() {
				for {
					stream, err := connection.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
						defer func() { _ = stream.Close() }()
						var length uint16
						if binary.Read(stream, binary.BigEndian, &length) != nil {
							return
						}
						if length > longest {
							held <- struct{}{}
							<-connection.Context().Done()
							return
						}
						body := make([]byte, length)
						if _, err := io.ReadFull(stream, body); err != nil {
							return
						}
						question := new(dns.Msg)
						if question.Unpack(body) != nil {
							return
						}
						packed, err := answerTo(question, answer).Pack()
						if err != nil {
							return
						}
						framed := make([]byte, 2+len(packed))
						binary.BigEndian.PutUint16(framed, uint16(len(packed)))
						copy(framed[2:], packed)
						_, _ = stream.Write(framed)
					}()
				}
			}()
		}
	}()
	return resolver
}

func TestAQuestionGivenUpOnEndsItsWriteAndLeavesTheConnectionToTheOthers(t *testing.T) {
	certificate, own := selfSigned(t)
	held := make(chan struct{}, 1)
	resolver := startQUICResolverWithANarrowWindow(t, certificate, "203.0.113.7", 512, held)
	roots := x509.NewCertPool()
	roots.AddCert(own)
	exchanger := newQUICExchanger(roots, 10*time.Second, nil)
	t.Cleanup(exchanger.close)
	long := new(dns.Msg)
	long.SetQuestion(dns.Fqdn("www.example.com"), dns.TypeA)
	long.SetEdns0(dns.DefaultMsgSize, false)
	long.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{Padding: make([]byte, 8192)}}

	ctx, cancel := context.WithCancel(context.Background())
	given := make(chan error, 1)
	go func() {
		_, err := exchanger.exchange(ctx, long, resolver.address)
		given <- err
	}()
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("the long question never reached the resolver")
	}
	cancel()
	select {
	case <-given:
	case <-time.After(2 * time.Second):
		t.Fatal("a question given up on still waits to write")
	}

	short := new(dns.Msg)
	short.SetQuestion(dns.Fqdn("files.example.com"), dns.TypeA)
	if _, err := exchanger.exchange(context.Background(), short, resolver.address); err != nil {
		t.Fatalf("the question beside went unanswered: %v", err)
	}
	if got := resolver.connections.Load(); got != 1 {
		t.Errorf("%d connections, want the one both questions share", got)
	}
}

// Pings of its own would hold the connection open for the whole session after a
// single question. The resolver's five seconds are the least quic-go takes.
func TestAQuietQUICConnectionClosesAndTheNextQuestionDials(t *testing.T) {
	certificate, own := selfSigned(t)
	resolver := startQUICResolver(t, certificate, "203.0.113.7", false)
	roots := x509.NewCertPool()
	roots.AddCert(own)
	exchanger := newQUICExchanger(roots, testTimeout, nil)
	t.Cleanup(exchanger.close)
	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn("www.example.com"), dns.TypeA)

	if _, err := exchanger.exchange(context.Background(), request, resolver.address); err != nil {
		t.Fatalf("the first question went unanswered: %v", err)
	}
	upstream := exchanger.upstreamFor(resolver.address)
	upstream.mutex.Lock()
	held := upstream.connection
	upstream.mutex.Unlock()
	select {
	case <-held.Context().Done():
	case <-time.After(10 * time.Second):
		t.Fatal("a quiet connection stayed open past its idle time")
	}

	if _, err := exchanger.exchange(context.Background(), request, resolver.address); err != nil {
		t.Fatalf("the question after the quiet went unanswered: %v", err)
	}
	if got := resolver.connections.Load(); got != 2 {
		t.Errorf("%d connections, want a fresh one after the quiet", got)
	}
}
