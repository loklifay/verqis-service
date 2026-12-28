package xray

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"verqis-service/internal/jsondoc"
	"verqis-service/internal/logging"
	"verqis.local/netkit/failover"
	"verqis.local/netkit/race"
)

const (
	// reachStagger gives an address a round trip before the next is dialled too.
	reachStagger = 250 * time.Millisecond

	// reachBudget bounds the start path for every server of the document together.
	reachBudget = 3 * time.Second

	// reachAtOnce bounds the servers probed together, and so the sockets open.
	reachAtOnce = 16

	// reachAfterLookup is what the first server's probe keeps past a lookup that took the budget.
	reachAfterLookup = time.Second
)

// Dial opens a connection, in the shape of net.Dialer.DialContext.
type Dial func(ctx context.Context, network, address string) (net.Conn, error)

// reachAll resolves [names] and picks the address of each that takes a
// connection, [reachAtOnce] at a time within one [reachBudget]. Answers in the
// order of [names], an unresolved one has no address.
func reachAll(
	attempt context.Context, document map[string]any, names []string,
	resolve func(context.Context, string) ([]netip.Addr, error), dial Dial,
) []netip.Addr {
	ctx, cancel := context.WithTimeout(attempt, reachBudget)
	defer cancel()
	chosen := make([]netip.Addr, len(names))
	slots := make(chan struct{}, reachAtOnce)
	var probes sync.WaitGroup
	for index, name := range names {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			probes.Wait()
			return chosen
		}
		probes.Go(func() {
			defer func() { <-slots }()
			within := ctx
			if index == 0 {
				within = attempt
			}
			candidates, err := resolve(within, name)
			if err != nil || len(candidates) == 0 {
				return
			}
			probe := ctx
			if index == 0 {
				var stop context.CancelFunc
				probe, stop = probeAfterLookup(attempt, ctx)
				defer stop()
			}
			chosen[index] = reachable(probe, document, name, candidates, dial)
		})
	}
	probes.Wait()
	return chosen
}

// probeAfterLookup is the shared budget, or [reachAfterLookup] from now if that ends sooner.
// The attempt's own deadline and cancellation still bound it.
func probeAfterLookup(attempt, shared context.Context) (context.Context, context.CancelFunc) {
	deadline, _ := shared.Deadline()
	if floor := time.Now().Add(reachAfterLookup); deadline.Before(floor) {
		deadline = floor
	}
	return context.WithDeadline(attempt, deadline)
}

// reachable is the first of [candidates] that takes a TCP connection on the port
// the outbound naming [host] uses, the families tried in turn. The first is kept
// when the protocol allows no TCP check or none connects.
func reachable(ctx context.Context, document map[string]any, host string, candidates []netip.Addr, dial Dial) netip.Addr {
	if len(candidates) < 2 || dial == nil {
		return candidates[0]
	}
	port, ok := tcpPortOf(document, host)
	if !ok {
		return candidates[0]
	}
	var order failover.Order[netip.Addr]
	_, taken, err := failover.Ask(ctx, &order, race.Interleaved(candidates), reachStagger,
		func(ctx context.Context, address netip.Addr) (struct{}, error) {
			connection, err := dial(ctx, "tcp", netip.AddrPortFrom(address, port).String())
			if err != nil {
				return struct{}{}, err
			}
			_ = connection.Close()
			return struct{}{}, nil
		})
	if err != nil {
		if ctx.Err() != nil {
			logging.Printf("xray: the budget ran out before one of %d addresses of a server took a connection, the first is kept", len(candidates))
		} else {
			logging.Printf("xray: none of %d addresses of a server took a connection, the first is kept", len(candidates))
		}
		return candidates[0]
	}
	if taken != candidates[0] {
		logging.Printf("xray: the first of %d addresses of a server took no connection, another is used", len(candidates))
	}
	return taken
}

// tcpPortOf is the port of the first proxy outbound naming [host], when that
// outbound reaches it directly over TCP. Hysteria and MASQUE are skipped, as a
// TCP answer says nothing about them.
func tcpPortOf(document map[string]any, host string) (uint16, bool) {
	for outbound, settings := range outboundSettings(document) {
		if !proxyProtocols[strings.ToLower(jsondoc.Text(outbound["protocol"]))] ||
			jsondoc.Text(settings["address"]) != host {
			continue
		}
		if !overTCP(outbound) {
			return 0, false
		}
		port, err := strconv.ParseUint(jsondoc.Field(settings, "port"), 10, 16)
		return uint16(port), err == nil && port > 0
	}
	return 0, false
}

// proxyProtocols are the outbounds that kept their server in `vnext` or
// `servers` in older documents.
var proxyProtocols = map[string]bool{
	"vless": true, "vmess": true, "trojan": true, "shadowsocks": true, "socks": true, "http": true,
}

// overTCP answers whether a TCP handshake with the server says the outbound can
// reach it. mKCP, Hysteria and XHTTP over HTTP/3 are UDP, and a chained outbound
// reaches its server through another one.
func overTCP(outbound map[string]any) bool {
	switch strings.ToLower(jsondoc.Text(outbound["protocol"])) {
	case "vless", "vmess", "trojan", "shadowsocks":
	default:
		return false
	}
	if _, chained := outbound["proxySettings"].(map[string]any); chained {
		return false
	}
	stream, _ := outbound["streamSettings"].(map[string]any)
	if sockopt, ok := stream["sockopt"].(map[string]any); ok && jsondoc.Field(sockopt, "dialerProxy") != "" {
		return false
	}
	switch strings.ToLower(jsondoc.Text(stream["network"])) {
	case "", "raw", "tcp", "ws", "websocket", "httpupgrade", "grpc":
		return true
	case "xhttp", "splithttp":
		tls, _ := stream["tlsSettings"].(map[string]any)
		return !slices.ContainsFunc(list(tls["alpn"]), func(protocol any) bool {
			return strings.EqualFold(jsondoc.Text(protocol), "h3")
		})
	}
	return false
}
