package dnsroute

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// Transport is how the resolver reaches the config's servers. It hides the name from the network, not from the resolver.
type Transport string

const (
	// UDP on 53, and whatever the network makes of it.
	TransportPlain Transport = "plain"

	// DNS over TLS, RFC 7858.
	TransportTLS Transport = "tls"

	// DNS over HTTPS, RFC 8484.
	TransportHTTPS Transport = "https"

	// DNS over QUIC, RFC 9250.
	TransportQUIC Transport = "quic"
)

const (
	plainPort = 53
	tlsPort   = 853
	httpsPort = 443
	quicPort  = 853
)

// ParseTransport reads the client's word, empty is plain. An unknown word comes back with
// the error and a value the resolver refuses to start on.
func ParseTransport(word string) (Transport, error) {
	transport := Transport(word)
	switch transport {
	case "", TransportPlain:
		return TransportPlain, nil
	case TransportTLS, TransportHTTPS, TransportQUIC:
		return transport, nil
	}
	return transport, fmt.Errorf("dnsroute: unknown transport %q", word)
}

// Encrypted is true for anything but plain, an unknown word included.
func (t Transport) Encrypted() bool {
	return t != "" && t != TransportPlain
}

// orPlain names an unchosen transport for the log.
func (t Transport) orPlain() Transport {
	if t == "" {
		return TransportPlain
	}
	return t
}

func (t Transport) Port() uint16 {
	switch t {
	case TransportTLS:
		return tlsPort
	case TransportHTTPS:
		return httpsPort
	case TransportQUIC:
		return quicPort
	}
	return plainPort
}

// endpointsFor turns the config's servers into places to ask, with the transport's port.
// An encrypted transport needs literal addresses, as looking up a name would be a query in the open.
func endpointsFor(servers []string, transport Transport) ([]upstreamAddress, error) {
	known, err := ParseTransport(string(transport))
	if err != nil {
		return nil, err
	}
	if !known.Encrypted() {
		return routedNormally(withPort(servers)), nil
	}

	port := strconv.Itoa(int(known.Port()))
	endpoints := make([]upstreamAddress, 0, len(servers))
	for _, server := range servers {
		address, err := netip.ParseAddr(server)
		if err != nil {
			return nil, fmt.Errorf(
				"dnsroute: %s needs the address of a resolver, not %q", known, server)
		}
		endpoints = append(endpoints, upstreamAddress{
			address:   net.JoinHostPort(address.String(), port),
			encrypted: true,
		})
	}
	return endpoints, nil
}
