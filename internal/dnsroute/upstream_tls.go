package dnsroute

import (
	"context"
	"crypto/x509"
	"net"
	"time"

	"github.com/miekg/dns"
	"verqis.local/netkit/idlepool"
)

// idleTLSConnections are kept per resolver: a stub asks in bursts, and past a few,
// dialling is cheaper.
const idleTLSConnections = 4

// tlsExchanger is DNS over TLS, RFC 7858, keeping connections to avoid a handshake
// per name.
type tlsExchanger struct {
	client  *dns.Client
	timeout time.Duration
	idle    idlepool.Pool[string, *dns.Conn]
}

func newTLSExchanger(roots *x509.CertPool, timeout time.Duration, through DialControl) *tlsExchanger {
	return &tlsExchanger{
		client: &dns.Client{
			Net:       "tcp-tls",
			TLSConfig: clientTLS(roots),
			Timeout:   timeout,
			// With a Dialer set, the client's timeout does not cover connecting.
			Dialer: &net.Dialer{Timeout: timeout, Control: through},
		},
		timeout: timeout,
		idle:    idlepool.Pool[string, *dns.Conn]{Idle: idleUpstreamTimeout, Most: idleTLSConnections},
	}
}

func (e *tlsExchanger) exchange(ctx context.Context, request *dns.Msg, address string) (*dns.Msg, error) {
	return idlepool.Exchange(ctx, &e.idle, address,
		func(ctx context.Context) (*dns.Conn, error) { return e.client.DialContext(ctx, address) },
		func(connection *dns.Conn) (*dns.Msg, error) { return e.ask(ctx, connection, request) },
	)
}

func (e *tlsExchanger) ask(ctx context.Context, connection *dns.Conn, request *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	return exchangeOver(ctx, e.client, request.Copy(), connection)
}

func (e *tlsExchanger) reset() { e.idle.Reset() }

func (e *tlsExchanger) close() { e.idle.Close() }
