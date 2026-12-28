package dnsroute

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/miekg/dns"
	"verqis.local/netkit/dnspad"
)

// encryptedUpstreamTimeout covers dialling and a first handshake.
const encryptedUpstreamTimeout = 6 * time.Second

// idleUpstreamTimeout closes a connection a quiet session no longer uses.
const idleUpstreamTimeout = 30 * time.Second

// exchanger asks one server one question over an encrypted transport and never
// falls back to the open.
type exchanger interface {
	// exchange asks [address], a host and port. The answer keeps the request's ID.
	exchange(ctx context.Context, request *dns.Msg, address string) (*dns.Msg, error)

	// reset drops what is held open when the network changes, as QUIC does not migrate.
	reset()

	close()
}

// newExchanger builds the session's exchanger, nil for the plain transport.
// A nil [roots] means the machine store, [through] is given to every socket.
func newExchanger(
	transport Transport, roots *x509.CertPool, timeout time.Duration, through DialControl,
) (exchanger, error) {
	switch transport {
	case "", TransportPlain:
		return nil, nil
	case TransportTLS:
		return newTLSExchanger(roots, timeout, through), nil
	case TransportHTTPS:
		return newHTTPSExchanger(roots, timeout, through), nil
	case TransportQUIC:
		return newQUICExchanger(roots, timeout, through), nil
	}
	return nil, fmt.Errorf("dnsroute: unknown transport %q", transport)
}

// clientTLS leaves the server name out: each transport fills it from the literal address,
// which keeps SNI off the wire and checks the certificate against the address.
func clientTLS(roots *x509.CertPool) *tls.Config {
	return &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
}

// asked zeroes the ID, as RFC 8484 asks. The answer gets the caller's ID back.
func asked(request *dns.Msg) ([]byte, error) {
	outgoing := request.Copy()
	outgoing.Id = 0
	return outgoing.Pack()
}

func answered(payload []byte, request *dns.Msg) (*dns.Msg, error) {
	response := new(dns.Msg)
	if err := response.Unpack(payload); err != nil {
		return nil, err
	}
	response.Id = request.Id
	return response, nil
}

// exchangePadded pads the question so its length does not name the name, and
// hands the stub an answer without the padding or an OPT record it never sent.
func exchangePadded(
	ctx context.Context, carrier exchanger, request *dns.Msg, address string,
) (*dns.Msg, error) {
	packed, err := request.Pack()
	if err != nil {
		return nil, err
	}
	padded, addedOption, err := dnspad.Query(packed)
	if err != nil {
		return nil, err
	}
	asked := new(dns.Msg)
	if err := asked.Unpack(padded); err != nil {
		return nil, err
	}
	response, err := carrier.exchange(ctx, asked, address)
	if err != nil {
		return nil, err
	}
	packed, err = response.Pack()
	if err != nil {
		return nil, err
	}
	bare, err := dnspad.Answer(packed, addedOption)
	if err != nil {
		return nil, err
	}
	return answered(bare, request)
}
