package route

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// stuckBypass is a set whose deletions fail while [stuck] holds, its retries
// queued for the test to run.
type stuckBypass struct {
	Bypass
	stuck   bool
	retries []func()
}

func newStuckBypass(held ...netip.Prefix) *stuckBypass {
	bypass := &stuckBypass{}
	bypass.remove = func(*netlink.Route) error {
		if bypass.stuck {
			return errors.New("stuck")
		}
		return nil
	}
	bypass.retry.Schedule = func(_ time.Duration, again func()) { bypass.retries = append(bypass.retries, again) }
	for _, prefix := range held {
		bypass.routes = append(bypass.routes, throwRoute(prefix))
	}
	return bypass
}

func TestADroppedBypassRouteThatWouldNotDeleteIsTriedAgain(t *testing.T) {
	bypass := newStuckBypass(netip.MustParsePrefix("203.0.113.0/24"))
	bypass.stuck = true

	if _, _, err := bypass.Lay(Physical{}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if bypass.Pending() != 1 || len(bypass.retries) != 1 {
		t.Fatalf("%d routes pending, %d retries queued; want 1 and 1", bypass.Pending(), len(bypass.retries))
	}

	bypass.stuck = false
	bypass.retries[0]()
	if bypass.Pending() != 0 {
		t.Fatalf("%d routes still pending after the retry", bypass.Pending())
	}
}

func TestAStaleRouteASetWantsAgainIsLeftStanding(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dropped := netip.MustParsePrefix("203.0.113.0/24")
	bypass := newStuckBypass(dropped)
	bypass.stuck = true
	if _, _, err := bypass.Lay(Physical{}, nil, nil); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = netlink.RouteDel(throwRoute(dropped)) })
	if _, _, err := bypass.Lay(Physical{V4: Gateway{LUID: 1}}, []netip.Prefix{dropped}, nil); err != nil {
		t.Fatal(err)
	}
	bypass.stuck = false
	removed := 0
	bypass.remove = func(*netlink.Route) error { removed++; return nil }
	bypass.retries[0]()

	if removed != 0 || bypass.Pending() != 0 {
		t.Fatalf("the retry deleted %d routes a set wants again, %d pending", removed, bypass.Pending())
	}
}
