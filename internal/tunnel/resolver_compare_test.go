package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"verqis-service/internal/route"
)

func TestResolversAreNotComparedWithoutASession(t *testing.T) {
	manager := &Manager{}

	if _, err := manager.CompareResolvers(context.Background(), "example.org", netip.MustParseAddr("172.29.172.254")); !errors.Is(err, ErrCannotProbe) {
		t.Fatalf("err = %v, want ErrCannotProbe", err)
	}
}

func TestAControllerWithoutATunnelCannotLookUp(t *testing.T) {
	controller := &Controller{}

	_, err := controller.lookupInTunnel(context.Background(), "example.org", netip.MustParseAddrPort("172.29.172.254:53"))
	if !errors.Is(err, ErrCannotProbe) {
		t.Fatalf("err = %v, want ErrCannotProbe", err)
	}
}

// The proxy mode has no tunnel of its own to ask through.
func TestTheProxyModeCannotLookUp(t *testing.T) {
	_, err := (&proxyController{}).lookupInTunnel(context.Background(), "example.org", netip.MustParseAddrPort("172.29.172.254:53"))
	if !errors.Is(err, ErrCannotProbe) {
		t.Fatalf("err = %v, want ErrCannotProbe", err)
	}
}

func TestTheNetworksResolverOnLoopbackIsAskedThroughNoInterface(t *testing.T) {
	for resolver, want := range map[string]uint32{
		"127.0.0.1": 0,
		"::1":       0,
		"192.0.2.1": 4,
	} {
		physical := route.Physical{
			V4:        route.Gateway{LUID: 1, Index: 4},
			Resolvers: []netip.Addr{netip.MustParseAddr(resolver)},
		}
		if _, index := networkResolver(physical); index != want {
			t.Errorf("%s is asked through %d, want %d", resolver, index, want)
		}
	}
}
