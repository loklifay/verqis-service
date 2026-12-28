package dnsroute

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/miekg/dns"
	"verqis.local/netkit/resolverprobe"
)

// enough lets a stage that answers do so, testTimeout is spent in full by a silent one.
const enough = 10 * time.Second

func trusting(certificates ...*x509.Certificate) *x509.CertPool {
	roots := x509.NewCertPool()
	for _, certificate := range certificates {
		roots.AddCert(certificate)
	}
	return roots
}

func dialled(ctx context.Context, network string, address netip.AddrPort) (net.Conn, error) {
	return new(net.Dialer).DialContext(ctx, network, address.String())
}

func checkedOverQUIC(t *testing.T, address string, roots *x509.CertPool, timeout time.Duration) resolverprobe.Verdict {
	t.Helper()
	return CheckQUIC(context.Background(), netip.MustParseAddrPort(address), dialled, roots, timeout)
}

// startScriptedQUIC answers each question with what [answer] makes of it, by its
// number from one. Nil closes the connection instead.
func startScriptedQUIC(
	t *testing.T, certificate tls.Certificate, protocol string, answer func(number int64, question []byte) []byte,
) *fakeResolver {
	t.Helper()
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{protocol},
	}, &quic.Config{MaxIdleTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("no local port: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	resolver := &fakeResolver{address: listener.Addr().String()}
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
					var length uint16
					if binary.Read(stream, binary.BigEndian, &length) != nil {
						return
					}
					question := make([]byte, length)
					if _, err := io.ReadFull(stream, question); err != nil {
						return
					}
					response := answer(resolver.questions.Add(1), question)
					if response == nil {
						_ = connection.CloseWithError(0, "")
						return
					}
					_, _ = stream.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(response))), response...))
					_ = stream.Close()
				}
			}()
		}
	}()
	return resolver
}

// responding answers with [rcode], and with an address where that is a success.
func responding(t *testing.T, question []byte, rcode int) []byte {
	request := new(dns.Msg)
	if err := request.Unpack(question); err != nil {
		t.Errorf("an unreadable question: %v", err)
		return []byte{0}
	}
	response := answerTo(request, "203.0.113.7")
	response.Rcode = rcode
	if rcode != dns.RcodeSuccess {
		response.Answer = nil
	}
	packed, err := response.Pack()
	if err != nil {
		t.Errorf("no answer: %v", err)
		return []byte{0}
	}
	return packed
}

// startDatagrams hands each datagram to [reply], whose answer goes back as it is.
func startDatagrams(t *testing.T, reply func(datagram []byte) []byte) string {
	t.Helper()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port: %v", err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	go func() {
		buffer := make([]byte, 64*1024)
		for {
			size, client, err := socket.ReadFrom(buffer)
			if err != nil {
				return
			}
			if answer := reply(buffer[:size]); answer != nil {
				_, _ = socket.WriteTo(answer, client)
			}
		}
	}()
	return socket.LocalAddr().String()
}

func TestAResolverIsCheckedOverOneQUICConnection(t *testing.T) {
	certificate, trusted := selfSigned(t)
	resolver := startScriptedQUIC(t, certificate, quicALPN, func(_ int64, question []byte) []byte {
		if len(question)%128 != 0 {
			t.Errorf("the question is %d bytes long, want it padded", len(question))
		}
		if id := binary.BigEndian.Uint16(question); id != 0 {
			t.Errorf("the question carries the identifier %d, want none", id)
		}
		return responding(t, question, dns.RcodeSuccess)
	})

	verdict := checkedOverQUIC(t, resolver.address, trusting(trusted), enough)

	if verdict.Stage != "" || verdict.FirstMillis == nil || verdict.RepeatMillis == nil {
		t.Errorf("an answering resolver read as %+v", verdict)
	}
	if opened := resolver.connections.Load(); opened != 1 {
		t.Errorf("%d connections were opened, want 1", opened)
	}
}

// QUIC has no connection before its handshake, so only a datagram back tells a
// port that answers from one that does not.
func TestAQUICHandshakeFailsApartFromASilentPort(t *testing.T) {
	certificate, trusted := selfSigned(t)
	web := startScriptedQUIC(t, certificate, "h3", func(int64, []byte) []byte { return nil })
	for _, tc := range []struct {
		name    string
		address string
		timeout time.Duration
		want    resolverprobe.Verdict
	}{
		{
			"nothing came back", startDatagrams(t, func([]byte) []byte { return nil }), testTimeout,
			resolverprobe.Verdict{Stage: resolverprobe.StageConnection, Reason: resolverprobe.ReasonSilent},
		},
		{
			"what came back is no handshake", startDatagrams(t, func([]byte) []byte { return []byte("?") }), testTimeout,
			resolverprobe.Verdict{Stage: resolverprobe.StageTLS, Reason: resolverprobe.ReasonSilent},
		},
		{
			"another protocol over QUIC", web.address, enough,
			resolverprobe.Verdict{Stage: resolverprobe.StageTLS, Reason: resolverprobe.ReasonFailed},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if verdict := checkedOverQUIC(t, tc.address, trusting(trusted), tc.timeout); verdict != tc.want {
				t.Errorf("read as %+v, want %+v", verdict, tc.want)
			}
		})
	}
}

func TestACertificateFailsApartFromTheQUICHandshake(t *testing.T) {
	foreign, foreignRoot := selfSignedWith(t, func(template *x509.Certificate) {
		template.IPAddresses, template.DNSNames = nil, []string{"dns.example.net"}
	})
	expired, expiredRoot := selfSignedWith(t, func(template *x509.Certificate) {
		template.NotAfter = time.Now().Add(-time.Minute)
	})
	unknown, _ := selfSigned(t)
	for _, tc := range []struct {
		name  string
		shown tls.Certificate
		roots *x509.CertPool
		want  resolverprobe.Verdict
	}{
		{"another name", foreign, trusting(foreignRoot), resolverprobe.Verdict{
			Stage: resolverprobe.StageCertificate, Reason: resolverprobe.ReasonName, IssuedTo: "dns.example.net",
		}},
		{"expired", expired, trusting(expiredRoot), resolverprobe.Verdict{
			Stage: resolverprobe.StageCertificate, Reason: resolverprobe.ReasonExpired,
		}},
		{"unknown authority", unknown, trusting(), resolverprobe.Verdict{
			Stage: resolverprobe.StageCertificate, Reason: resolverprobe.ReasonUntrusted,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := startQUICResolver(t, tc.shown, "203.0.113.7", false)
			if verdict := checkedOverQUIC(t, resolver.address, tc.roots, enough); verdict != tc.want {
				t.Errorf("read as %+v, want %+v", verdict, tc.want)
			}
		})
	}
}

func TestWhatCameBackOverQUICInPlaceOfAnAnswerIsTold(t *testing.T) {
	certificate, trusted := selfSigned(t)
	for _, tc := range []struct {
		name    string
		address string
		timeout time.Duration
		reason  string
	}{
		{"nothing", startQUICResolver(t, certificate, "", true).address, testTimeout, resolverprobe.ReasonSilent},
		{"a page", startScriptedQUIC(t, certificate, quicALPN, func(int64, []byte) []byte {
			return []byte("<html></html>")
		}).address, enough, resolverprobe.ReasonForeign},
		{"a refusal", startScriptedQUIC(t, certificate, quicALPN, func(_ int64, question []byte) []byte {
			return responding(t, question, dns.RcodeRefused)
		}).address, enough, resolverprobe.ReasonDeclined},
		{"the end of the connection", startScriptedQUIC(t, certificate, quicALPN, func(int64, []byte) []byte {
			return nil
		}).address, enough, resolverprobe.ReasonFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verdict := checkedOverQUIC(t, tc.address, trusting(trusted), tc.timeout)
			if want := (resolverprobe.Verdict{Stage: resolverprobe.StageAnswer, Reason: tc.reason}); verdict != want {
				t.Errorf("read as %+v, want %+v", verdict, want)
			}
		})
	}
}

func TestAQUICConnectionLostBetweenTheQuestionsIsOpenedAgain(t *testing.T) {
	certificate, trusted := selfSigned(t)
	resolver := startScriptedQUIC(t, certificate, quicALPN, func(number int64, question []byte) []byte {
		if number == 2 {
			return nil
		}
		return responding(t, question, dns.RcodeSuccess)
	})

	verdict := checkedOverQUIC(t, resolver.address, trusting(trusted), enough)

	if verdict.Stage != "" || verdict.RepeatMillis == nil {
		t.Errorf("read as %+v", verdict)
	}
	if opened := resolver.connections.Load(); opened != 2 {
		t.Errorf("%d connections were opened, want 2", opened)
	}
}

// The streams hear of the end before the connection's own context does, so a context
// still open does not make the connection a live one.
func TestAQUICConnectionIsDeadByTheErrorOfItsStream(t *testing.T) {
	certificate, trusted := selfSigned(t)
	resolver := startQUICResolver(t, certificate, "203.0.113.7", false)
	settings, config := quicClient(trusting(trusted), "127.0.0.1")
	connection, err := quic.DialAddr(context.Background(), resolver.address, settings, config)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.CloseWithError(0, "") }()

	for _, tc := range []struct {
		err  error
		want bool
	}{
		{&quic.ApplicationError{Remote: true}, true},
		{&quic.TransportError{Remote: true}, true},
		{&quic.IdleTimeoutError{}, true},
		{&quic.StatelessResetError{}, true},
		{&quic.StreamError{Remote: true}, false},
		{context.DeadlineExceeded, false},
		{io.ErrUnexpectedEOF, false},
	} {
		if got := died(connection, fmt.Errorf("read: %w", tc.err)); got != tc.want {
			t.Errorf("%T reads as the end of the connection: %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestAQUICCheckDialsTheResolverAloneAndClosesItsSocket(t *testing.T) {
	certificate, trusted := selfSigned(t)
	resolver := startQUICResolver(t, certificate, "203.0.113.7", false)
	var dials []string
	var closed atomic.Int32
	dial := func(ctx context.Context, network string, address netip.AddrPort) (net.Conn, error) {
		dials = append(dials, network+" "+address.String())
		socket, err := dialled(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &closing{UDPConn: socket.(*net.UDPConn), closed: &closed}, nil
	}

	for _, roots := range []*x509.CertPool{trusting(trusted), trusting()} {
		CheckQUIC(context.Background(), netip.MustParseAddrPort(resolver.address), dial, roots, enough)
	}

	if want := []string{"udp " + resolver.address, "udp " + resolver.address}; !slices.Equal(dials, want) {
		t.Errorf("dialled %v, want %v", dials, want)
	}
	if closed.Load() != 2 {
		t.Errorf("%d of 2 sockets were closed behind the checks", closed.Load())
	}
}

type closing struct {
	*net.UDPConn
	closed *atomic.Int32
}

func (c *closing) Close() error {
	c.closed.Add(1)
	return c.UDPConn.Close()
}

func TestAQUICCheckWhoseDialIsRefusedFailsAtTheConnection(t *testing.T) {
	refused := func(context.Context, string, netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("the dial was refused")
	}
	verdict := CheckQUIC(context.Background(), netip.MustParseAddrPort("192.0.2.53:853"), refused, nil, enough)
	if want := (resolverprobe.Verdict{Stage: resolverprobe.StageConnection, Reason: resolverprobe.ReasonFailed}); verdict != want {
		t.Errorf("read as %+v, want %+v", verdict, want)
	}
}
