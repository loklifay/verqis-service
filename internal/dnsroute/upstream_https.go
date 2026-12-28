package dnsroute

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/miekg/dns"
	"verqis.local/netkit/doh"
)

// httpsExchanger is DNS over HTTPS, RFC 8484: the message POSTed as a body. It
// looks like any web request, and HTTP/2 carries several questions per
// connection.
type httpsExchanger struct {
	roots   *x509.CertPool
	timeout time.Duration
	through DialControl

	mutex  sync.Mutex
	client *http.Client
}

func newHTTPSExchanger(roots *x509.CertPool, timeout time.Duration, through DialControl) *httpsExchanger {
	e := &httpsExchanger{roots: roots, timeout: timeout, through: through}
	e.client = e.fresh()
	return e
}

func (e *httpsExchanger) fresh() *http.Client {
	transport := &http.Transport{
		TLSClientConfig:   clientTLS(e.roots),
		ForceAttemptHTTP2: true,
		DialContext:       (&net.Dialer{Timeout: e.timeout, Control: e.through}).DialContext,
		// A handshake outlives the question that began it and the client's own timeout.
		TLSHandshakeTimeout: e.timeout,
		IdleConnTimeout:     idleUpstreamTimeout,
	}
	return &http.Client{Transport: transport, Timeout: e.timeout, CheckRedirect: doh.CheckRedirect}
}

func (e *httpsExchanger) exchange(ctx context.Context, request *dns.Msg, address string) (*dns.Msg, error) {
	body, err := asked(request)
	if err != nil {
		return nil, err
	}

	e.mutex.Lock()
	client := e.client
	e.mutex.Unlock()
	payload, err := doh.Exchange(ctx, client, address, body)
	if err != nil {
		return nil, err
	}
	return answered(payload, request)
}

// reset moves the questions to come onto a new transport, as an HTTP/2 connection busy with
// one would carry them over a path the network change may have taken. Those already asked finish where they are.
func (e *httpsExchanger) reset() {
	e.mutex.Lock()
	old := e.client
	e.client = e.fresh()
	e.mutex.Unlock()
	old.CloseIdleConnections()
}

func (e *httpsExchanger) close() {
	e.mutex.Lock()
	client := e.client
	e.mutex.Unlock()
	client.CloseIdleConnections()
}
