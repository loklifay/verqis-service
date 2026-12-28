package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"verqis-service/internal/dnsroute"
	"verqis.local/netkit/resolverprobe"
)

func TestAResolverIsNotCheckedWithoutASession(t *testing.T) {
	manager := &Manager{}

	_, err := manager.CheckResolver(context.Background(), netip.MustParseAddr("192.0.2.53"), resolverprobe.TransportHTTPS)
	if !errors.Is(err, ErrCannotProbe) {
		t.Fatalf("err = %v, want ErrCannotProbe", err)
	}
}

func TestAResolverPastTheTunnelIsNotChecked(t *testing.T) {
	controller := &Controller{
		state: StateConnected,
		table: explained(withSites("2", "192.0.2.0/24")),
	}

	if controller.routesIntoTunnel(netip.MustParseAddr("192.0.2.53")) {
		t.Error("a resolver routed past the tunnel reads as one inside it")
	}
	if !controller.routesIntoTunnel(netip.MustParseAddr("198.51.100.53")) {
		t.Error("a resolver inside the tunnel reads as one past it")
	}
	_, err := controller.checkResolver(context.Background(), netip.MustParseAddr("192.0.2.53"), resolverprobe.TransportTLS)
	if !errors.Is(err, ErrCannotProbe) {
		t.Errorf("err = %v, want ErrCannotProbe", err)
	}
}

func TestATransportWithNoCheckIsNotAskedInTheOpen(t *testing.T) {
	controller := &Controller{state: StateConnected}

	_, err := controller.checkResolver(context.Background(), netip.MustParseAddr("192.0.2.53"), "sdns")
	if !errors.Is(err, ErrCannotProbe) || !errors.Is(err, resolverprobe.ErrTransport) {
		t.Errorf("err = %v", err)
	}
}

func TestEachTransportIsAskedOverItsOwnNetwork(t *testing.T) {
	for transport, want := range map[resolverprobe.Transport]string{
		resolverprobe.TransportQUIC: "udp 192.0.2.53:853",
		resolverprobe.TransportTLS:  "tcp 192.0.2.53:853",
	} {
		port, err := transport.Port()
		if err != nil {
			t.Fatal(err)
		}
		var dialled []string
		verdict, err := askedOver(context.Background(), transport, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.53"), port),
			func(_ context.Context, network string, resolver netip.AddrPort) (net.Conn, error) {
				dialled = append(dialled, network+" "+resolver.String())
				return nil, errors.New("the dial was refused")
			})
		if err != nil || verdict.Stage != resolverprobe.StageConnection {
			t.Errorf("%s read as %+v, err = %v", transport, verdict, err)
		}
		if !slices.Equal(dialled, []string{want}) {
			t.Errorf("%s dialled %v, want %s", transport, dialled, want)
		}
	}
}

// guarded is a session whose guard notes the upstream of every set.
func guarded(routing NameRouting) (*Controller, *[][]netip.Addr) {
	opened := &[][]netip.Addr{}
	controller := &Controller{generation: 2, routing: routing}
	controller.protectNames = func(_, _, upstream []netip.Addr, _ bool, _ func() bool) error {
		*opened = append(*opened, upstream)
		return nil
	}
	return controller, opened
}

// The guard blocks the encrypted ports of the public resolvers, so a resolver
// not yet saved would fail on the service's own filter.
func TestTheGuardOpensToTheCheckedResolverForTheCheckAlone(t *testing.T) {
	checked := netip.MustParseAddr("9.9.9.9")
	own := netip.MustParseAddr("1.1.1.1")
	controller, opened := guarded(NameRouting{
		BypassLocalNetwork: true, Listen: netip.MustParseAddr("10.8.1.2"),
		Upstream: []string{"1.1.1.1"}, Transport: dnsroute.TransportTLS,
	})

	shut, err := controller.openGuardTo(2, checked)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal((*opened)[0], []netip.Addr{own, checked}) {
		t.Errorf("opened to %v", (*opened)[0])
	}
	// A live change in the middle keeps what the check needs.
	controller.startDNSGuard(2, controller.routing)
	if !slices.Contains((*opened)[1], checked) {
		t.Errorf("a set replaced under the check opens %v", (*opened)[1])
	}
	shut()
	if last := (*opened)[len(*opened)-1]; !slices.Equal(last, []netip.Addr{own}) {
		t.Errorf("after the check opened to %v, want the session's own", last)
	}
}

func TestTheGuardIsLeftAloneForTheSessionsOwnResolver(t *testing.T) {
	controller, opened := guarded(NameRouting{
		BypassLocalNetwork: true, Listen: netip.MustParseAddr("10.8.1.2"),
		Upstream: []string{"1.1.1.1"}, Transport: dnsroute.TransportTLS,
	})

	shut, err := controller.openGuardTo(2, netip.MustParseAddr("1.1.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	shut()
	if len(*opened) != 0 {
		t.Errorf("the guard was replaced %d times", len(*opened))
	}
}

// The set of the older routing went in last, over the one a live change put in.
func TestALiveChangeDuringTheCheckEndsWithItsOwnGuard(t *testing.T) {
	controller, opened := guarded(NameRouting{BypassLocalNetwork: true, Upstream: []string{"10.8.1.1"}})
	var allowed [][]netip.Addr
	next := NameRouting{BypassLocalNetwork: true, Upstream: []string{"10.9.0.1"}}
	controller.protectNames = func(resolvers, _, upstream []netip.Addr, _ bool, _ func() bool) error {
		allowed = append(allowed, resolvers)
		*opened = append(*opened, upstream)
		controller.mutex.Lock()
		controller.routing = next
		controller.mutex.Unlock()
		return nil
	}

	shut, err := controller.openGuardTo(2, netip.MustParseAddr("9.9.9.9"))
	if err != nil {
		t.Fatal(err)
	}
	if last := allowed[len(allowed)-1]; !slices.Equal(last, next.Resolvers()) {
		t.Errorf("the guard stands for %v, want %v", last, next.Resolvers())
	}
	shut()
	if last := (*opened)[len(*opened)-1]; len(last) != 0 {
		t.Errorf("after the check opened to %v", last)
	}
}

func TestAGuardThatWouldNotOpenChecksNothing(t *testing.T) {
	controller, _ := guarded(NameRouting{BypassLocalNetwork: true, Upstream: []string{"10.8.1.1"}})
	refused := errors.New("the transaction was refused")
	controller.protectNames = func(_, _, _ []netip.Addr, _ bool, _ func() bool) error { return refused }

	if _, err := controller.openGuardTo(2, netip.MustParseAddr("9.9.9.9")); !errors.Is(err, refused) {
		t.Errorf("err = %v", err)
	}
	if controller.checkedResolver.IsValid() {
		t.Error("the resolver stays let through after a check that never ran")
	}
}
