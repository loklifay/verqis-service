package dnsroute

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/miekg/dns"
)

// quicALPN is the ALPN token of RFC 9250.
const quicALPN = "doq"

// quicExchanger is DNS over QUIC, RFC 9250: one connection per resolver, a stream per question.
// QUIC does not migrate here, so a connection from a lost address dies silently.
type quicExchanger struct {
	roots   *x509.CertPool
	timeout time.Duration
	through DialControl

	mutex     sync.Mutex
	upstreams map[string]*quicUpstream
	closed    bool
}

// quicUpstream has its own lock, so dialling a quiet resolver does not hold up the other.
type quicUpstream struct {
	mutex      sync.Mutex
	connection *quic.Conn
	// dialing is the one attempt under way, which the questions behind it wait for outside the lock.
	dialing *quicDial
	// retired: a connection kept after a reset would outlive the session.
	retired bool
}

type quicDial struct {
	done       chan struct{}
	cancel     context.CancelFunc
	connection *quic.Conn
	err        error
}

var errRetired = errors.New("dnsroute: the connection was reset")

func newQUICExchanger(roots *x509.CertPool, timeout time.Duration, through DialControl) *quicExchanger {
	return &quicExchanger{
		roots:     roots,
		timeout:   timeout,
		through:   through,
		upstreams: map[string]*quicUpstream{},
	}
}

func (e *quicExchanger) exchange(ctx context.Context, request *dns.Msg, address string) (*dns.Msg, error) {
	upstream := e.upstreamFor(address)

	connection, reused, err := upstream.connect(ctx, e, address)
	if errors.Is(err, errRetired) && ctx.Err() == nil {
		upstream = e.upstreamFor(address)
		connection, reused, err = upstream.connect(ctx, e, address)
	}
	if err != nil {
		return nil, err
	}
	response, err := e.ask(ctx, connection, request)
	// A question that failed on a live connection is that question's alone.
	if err == nil || !reused || !died(connection, err) {
		return response, err
	}

	// A kept connection that died gets one fresh attempt.
	upstream.forget(connection)
	connection, _, err = upstream.connect(ctx, e, address)
	if err != nil {
		return nil, err
	}
	return e.ask(ctx, connection, request)
}

// died answers whether [err] of a stream is the end of its whole [connection]. The streams
// hear of that before the connection's own context does.
func died(connection *quic.Conn, err error) bool {
	if connection.Context().Err() != nil {
		return true
	}
	var (
		application *quic.ApplicationError
		transport   *quic.TransportError
		idle        *quic.IdleTimeoutError
		reset       *quic.StatelessResetError
	)
	return errors.As(err, &application) || errors.As(err, &transport) ||
		errors.As(err, &idle) || errors.As(err, &reset)
}

func (e *quicExchanger) ask(ctx context.Context, connection *quic.Conn, request *dns.Msg) (*dns.Msg, error) {
	body, err := asked(request)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	payload, err := askOverStream(ctx, connection, body)
	if err != nil {
		return nil, err
	}
	return answered(payload, request)
}

// askOverStream sends one length-prefixed question per stream and closes the write side.
// The read side is cancelled by hand, as the answer is read by length and never to EOF.
// A question given up on cancels both, or a write waiting on the resolver's window holds it to the deadline.
func askOverStream(ctx context.Context, connection *quic.Conn, body []byte) ([]byte, error) {
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = stream.Close() }()
	defer stream.CancelRead(0)
	stop := context.AfterFunc(ctx, func() {
		stream.CancelWrite(0)
		stream.CancelRead(0)
	})
	defer stop()

	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}

	framed := make([]byte, 2+len(body))
	binary.BigEndian.PutUint16(framed, uint16(len(body)))
	copy(framed[2:], body)
	if _, err := stream.Write(framed); err != nil {
		return nil, err
	}
	// Closing the write side tells the resolver the question is whole.
	if err := stream.Close(); err != nil {
		return nil, err
	}

	var length uint16
	if err := binary.Read(stream, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	if length == 0 {
		return nil, errors.New("dnsroute: the resolver answered nothing")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(stream, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// quicClient is how [host] is dialled, a literal address the certificate has to carry.
func quicClient(roots *x509.CertPool, host string) (*tls.Config, *quic.Config) {
	settings := clientTLS(roots)
	settings.NextProtos = []string{quicALPN}
	// This quic-go fork does not infer the name, an empty one checks the certificate against nothing.
	settings.ServerName = host
	// No keepalive: its pings would hold the connection open for good.
	return settings, &quic.Config{MaxIdleTimeout: idleUpstreamTimeout}
}

func (e *quicExchanger) dial(ctx context.Context, address string) (*quic.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	settings, config := quicClient(e.roots, host)

	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	if e.through == nil {
		return quic.DialAddr(ctx, address, settings, config)
	}
	target, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, err
	}
	socket, err := (&net.ListenConfig{Control: e.through}).ListenPacket(ctx, "udp", ":0")
	if err != nil {
		return nil, err
	}
	connection, err := quic.Dial(ctx, socket, target, settings, config)
	if err != nil {
		_ = socket.Close()
		return nil, err
	}
	// quic.Dial leaves a socket it was handed open after the connection.
	context.AfterFunc(connection.Context(), func() { _ = socket.Close() })
	return connection, nil
}

func (e *quicExchanger) upstreamFor(address string) *quicUpstream {
	e.mutex.Lock()
	defer e.mutex.Unlock()

	if e.closed {
		return &quicUpstream{retired: true}
	}
	upstream, known := e.upstreams[address]
	if !known {
		upstream = &quicUpstream{}
		e.upstreams[address] = upstream
	}
	return upstream
}

// connect answers the connection and whether it was already open, which makes a failure
// over it worth a retry. The dial belongs to no one question.
func (u *quicUpstream) connect(
	ctx context.Context, e *quicExchanger, address string,
) (*quic.Conn, bool, error) {
	u.mutex.Lock()
	if u.retired {
		u.mutex.Unlock()
		return nil, false, errRetired
	}
	if u.connection != nil && u.connection.Context().Err() == nil {
		connection := u.connection
		u.mutex.Unlock()
		return connection, true, nil
	}
	u.connection = nil
	attempt := u.dialing
	if attempt == nil {
		attempt = u.dial(e, address)
	}
	u.mutex.Unlock()

	select {
	case <-attempt.done:
		return attempt.connection, false, attempt.err
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

// dial starts the attempt with the lock held. Whatever it brings back to an upstream
// retired meanwhile is errRetired: the old network failed, not the question.
func (u *quicUpstream) dial(e *quicExchanger, address string) *quicDial {
	ctx, cancel := context.WithCancel(context.Background())
	attempt := &quicDial{done: make(chan struct{}), cancel: cancel}
	u.dialing = attempt
	go func() {
		defer close(attempt.done)
		defer cancel()
		connection, err := e.dial(ctx, address)

		u.mutex.Lock()
		u.dialing = nil
		if u.retired {
			if err == nil {
				_ = connection.CloseWithError(0, "")
			}
			connection, err = nil, errRetired
		}
		if err == nil {
			u.connection = connection
		}
		attempt.connection, attempt.err = connection, err
		u.mutex.Unlock()
	}()
	return attempt
}

func (u *quicUpstream) forget(connection *quic.Conn) {
	u.mutex.Lock()
	held := u.connection
	if held == connection {
		u.connection = nil
	}
	u.mutex.Unlock()

	if held == connection && held != nil {
		_ = held.CloseWithError(0, "")
	}
}

func (e *quicExchanger) reset() {
	e.mutex.Lock()
	upstreams := e.upstreams
	e.upstreams = map[string]*quicUpstream{}
	e.mutex.Unlock()

	for _, upstream := range upstreams {
		upstream.mutex.Lock()
		connection, attempt := upstream.connection, upstream.dialing
		upstream.connection = nil
		upstream.retired = true
		upstream.mutex.Unlock()

		if attempt != nil {
			attempt.cancel()
		}
		if connection != nil {
			_ = connection.CloseWithError(0, "")
		}
	}
}

func (e *quicExchanger) close() {
	e.mutex.Lock()
	e.closed = true
	e.mutex.Unlock()
	e.reset()
}
