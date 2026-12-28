package dnsroute

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/apernet/quic-go"
	"verqis.local/netkit/resolverprobe"
)

// CheckQUIC is [resolverprobe.Check] over DNS-over-QUIC, with the client a session asks by.
// QUIC opens no connection apart from its handshake, so the connection stage is passed by
// the first datagram back, and the TLS stage is the whole handshake.
func CheckQUIC(
	ctx context.Context, resolver netip.AddrPort, dial resolverprobe.Dial, roots *x509.CertPool, timeout time.Duration,
) resolverprobe.Verdict {
	way := &resolverprobe.Progress{}
	asking := &quicCarrier{resolver: resolver, dial: dial, roots: roots, way: way}
	return resolverprobe.CheckOver(ctx, asking, way, resolverprobe.TransportQUIC, timeout)
}

type quicCarrier struct {
	resolver   netip.AddrPort
	dial       resolverprobe.Dial
	roots      *x509.CertPool
	way        *resolverprobe.Progress
	connection *quic.Conn
	socket     net.Conn
}

// Ask retries once on a fresh connection where the kept one has died, as a session does.
func (c *quicCarrier) Ask(ctx context.Context, query []byte) ([]byte, error) {
	if c.connection != nil {
		answer, err := c.askKept(ctx, query)
		if err == nil || ctx.Err() != nil || !died(c.connection, err) {
			return answer, err
		}
		c.Close()
	}
	if err := c.open(ctx); err != nil {
		return nil, err
	}
	return c.askKept(ctx, query)
}

// askKept answers why the time ran out, as a stream given up on says only that it was cancelled.
func (c *quicCarrier) askKept(ctx context.Context, query []byte) ([]byte, error) {
	answer, err := askOverStream(ctx, c.connection, query)
	if err != nil && ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	return answer, err
}

func (c *quicCarrier) open(ctx context.Context) error {
	socket, err := c.dial(ctx, "udp", c.resolver)
	if err != nil {
		return err
	}
	settings, config := quicClient(c.roots, c.resolver.Addr().String())
	heard := &heardSocket{Conn: socket, heard: sync.OnceFunc(func() { c.way.Reach(resolverprobe.StageTLS) })}
	connection, err := quic.Dial(ctx, heard, socket.RemoteAddr(), settings, config)
	if err != nil {
		_ = socket.Close()
		return err
	}
	c.way.Reach(resolverprobe.StageAnswer)
	c.connection, c.socket = connection, socket
	return nil
}

func (c *quicCarrier) Close() {
	if c.connection == nil {
		return
	}
	_ = c.connection.CloseWithError(0, "")
	_ = c.socket.Close()
	c.connection, c.socket = nil, nil
}

// heardSocket is a connected datagram socket in the shape quic-go takes, which tells of
// the first datagram that came back.
type heardSocket struct {
	net.Conn
	heard func()
}

func (s *heardSocket) ReadFrom(buffer []byte) (int, net.Addr, error) {
	size, err := s.Read(buffer)
	if err == nil {
		s.heard()
	}
	return size, s.RemoteAddr(), err
}

func (s *heardSocket) WriteTo(packet []byte, _ net.Addr) (int, error) { return s.Write(packet) }

// SyscallConn lets quic-go forbid fragments, as it does on a session's own socket.
func (s *heardSocket) SyscallConn() (syscall.RawConn, error) {
	socket, ok := s.Conn.(syscall.Conn)
	if !ok {
		return nil, syscall.EINVAL
	}
	return socket.SyscallConn()
}
