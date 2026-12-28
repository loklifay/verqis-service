package zapret

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"verqis-service/internal/route"

	"verqis.local/dpiprobe"
	"verqis.local/netkit/resolverprobe"
)

// NewProber tries candidates past any tunnel: the socket is bound to the
// interface a tunnel would leave by, the one the run captures on.
func NewProber(store *Store) *Prober {
	return &Prober{
		Target: HostTarget,
		Start: func(ctx context.Context, invocation Invocation) (Stopper, error) {
			return store.Start(ctx, invocation)
		},
		Physical: func() (uint32, uint32, error) {
			physical, err := physicalInterface()
			if err != nil {
				return 0, 0, err
			}
			return physical.V4.Index, physical.V6.Index, nil
		},
		Resolve: func(ctx context.Context, name string) ([]netip.Addr, error) {
			physical, err := physicalInterface()
			if err != nil {
				return nil, err
			}
			return resolveOn(ctx, physical, name, askBound, net.DefaultResolver.LookupNetIP)
		},
		Handshake: handshake,
		QUIC:      quic,
	}
}

func physicalInterface() (route.Physical, error) {
	physical, err := route.PhysicalInterface(0)
	if err != nil {
		return route.Physical{}, fmt.Errorf("%w: %w", ErrNoInterface, err)
	}
	return physical, nil
}

var errNoAddress = errors.New("the network's resolvers gave no address")

// resolveOn asks the network's own resolvers from its interface, where the handshakes leave:
// a tunnel's resolver may name another CDN node. A network naming none leaves it to the system's.
// Each gets an even share of the time [ctx] leaves, [resolverTimeout] at most.
func resolveOn(
	ctx context.Context,
	physical route.Physical,
	name string,
	ask func(ctx context.Context, resolver netip.AddrPort, bind uint32, name string) ([]netip.Addr, error),
	system func(ctx context.Context, network, name string) ([]netip.Addr, error),
) ([]netip.Addr, error) {
	if len(physical.Resolvers) == 0 {
		return system(ctx, "ip", name)
	}
	err := errNoAddress
	for index, resolver := range physical.Resolvers {
		share := resolverTimeout
		if until, ok := ctx.Deadline(); ok {
			share = min(share, time.Until(until)/time.Duration(len(physical.Resolvers)-index))
		}
		asking, cancel := context.WithTimeout(ctx, share)
		var addresses []netip.Addr
		addresses, err = ask(asking, netip.AddrPortFrom(resolver, resolverprobe.Port), physical.Interface().Index, name)
		cancel()
		if err == nil && len(addresses) > 0 {
			return addresses, nil
		}
		if err == nil {
			err = errNoAddress
		}
	}
	return nil, err
}

func askBound(ctx context.Context, resolver netip.AddrPort, bind uint32, name string) ([]netip.Addr, error) {
	dialer := net.Dialer{Control: route.BindControl(bind)}
	answer, err := resolverprobe.Resolve(ctx, resolver,
		func(ctx context.Context, network string, resolver netip.AddrPort) (net.Conn, error) {
			return dialer.DialContext(ctx, network, resolver.String())
		}, false, name)
	return answer.Addresses, err
}

func quic(ctx context.Context, name string, address netip.Addr, bind uint32, version dpiprobe.QUICVersion, prelude bool) (dpiprobe.QUICReply, error) {
	dialer := net.Dialer{Control: route.BindControl(bind)}
	connection, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(address.String(), strconv.Itoa(443)))
	if err != nil {
		return dpiprobe.QUICReply{}, err
	}
	defer connection.Close()
	if prelude {
		return dpiprobe.TryQUICAfterPrelude(ctx, connection, name)
	}
	return dpiprobe.TryQUIC(ctx, connection, name, version)
}

func handshake(ctx context.Context, name string, address netip.Addr, bind uint32) (dpiprobe.Reply, bool, error) {
	dialer := net.Dialer{Control: route.BindControl(bind)}
	connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(address.String(), strconv.Itoa(443)))
	if err != nil {
		return dpiprobe.Reply{}, false, err
	}
	defer connection.Close()
	// A stop ends a read that would wait out its stall otherwise.
	defer context.AfterFunc(ctx, func() { _ = connection.Close() })()
	client, err := dpiprobe.HandshakeAsBrowser(ctx, connection, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12})
	if err != nil {
		return dpiprobe.Reply{}, true, err
	}
	reply, err := dpiprobe.ReadPastFreezeAsBrowser(ctx, client, name)
	return reply, true, err
}
