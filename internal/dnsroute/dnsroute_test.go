package dnsroute

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"verqis-service/internal/flowcond"
	"verqis.local/netkit/dnsrecord"
	"verqis.local/netkit/dnswire"
	"verqis.local/netkit/exchange"
	"verqis.local/netkit/localnet"
	"verqis.local/netkit/nameindex"
	"verqis.local/netkit/rulelist"
)

type fakeRouter struct {
	added   map[netip.Prefix]Direction
	removed []netip.Prefix
	failOn  netip.Prefix
	// stuck routes refuse to come away, as a failed RouteDel leaves them.
	stuck map[netip.Prefix]bool

	// adds and removals count the batches, each a write of the record on Windows.
	adds     int
	removals int
}

func newFakeRouter() *fakeRouter {
	return &fakeRouter{added: map[netip.Prefix]Direction{}}
}

func (f *fakeRouter) Add(routes []Route) map[netip.Prefix]error {
	f.adds++
	failed := map[netip.Prefix]error{}
	for _, route := range routes {
		if route.Destination == f.failOn {
			failed[route.Destination] = errors.New("no")
			continue
		}
		f.added[route.Destination] = route.Direction
	}
	return failed
}

func (f *fakeRouter) Remove(destinations []netip.Prefix) error {
	f.removals++
	var failed error
	for _, destination := range destinations {
		if f.stuck[destination] {
			failed = errors.New("stuck")
			continue
		}
		delete(f.added, destination)
		f.removed = append(f.removed, destination)
	}
	return failed
}

func zoneRules(direction Direction, byDefault Direction) Rules {
	return NameRules([]Rule{
		{Kind: KindZone, Value: "xn--p1ai", Direction: direction},
		{Kind: KindZone, Value: "ru", Direction: direction},
	}, byDefault)
}

func TestNameRulesKeepsOnlyNames(t *testing.T) {
	off := false
	rules := NameRules([]Rule{
		{Kind: "ip", Value: "203.0.113.0/24", Direction: DirectionBypass},
		{Kind: "geoip", Value: "ru", Direction: DirectionBypass},
		{Kind: KindZone, Value: "RU.", Direction: DirectionBypass},
		{Kind: KindDomain, Value: "", Direction: DirectionBypass},
		{Kind: KindDomain, Value: "off.example", Direction: DirectionBypass, Enabled: &off},
	}, DirectionTunnel)

	if len(rules.List) != 1 {
		t.Fatalf("kept %d rules, want 1: %+v", len(rules.List), rules.List)
	}
	if rules.List[0].Value != "ru" {
		t.Fatalf("value %q, want canonical %q", rules.List[0].Value, "ru")
	}
}

func TestMatchPrefersTheLongerRule(t *testing.T) {
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "ru", Direction: DirectionBypass},
		{Kind: KindZone, Value: "ads.example.ru", Direction: DirectionBlock},
		{Kind: KindDomain, Value: "exact.example.ru", Direction: DirectionTunnel},
	}, DirectionTunnel)

	cases := []struct {
		name string
		want Direction
		hit  bool
	}{
		{"www.example.ru.", DirectionBypass, true},
		{"ads.example.ru", DirectionBlock, true},
		{"deep.ads.example.ru", DirectionBlock, true},
		{"exact.example.ru", DirectionTunnel, true},
		{"sub.exact.example.ru", DirectionBypass, true},
		{"example.com", DirectionTunnel, false},
		{"notru", DirectionTunnel, false},
	}
	for _, item := range cases {
		got, hit := rules.Match(item.name)
		if got != item.want || hit != item.hit {
			t.Errorf("%s: got (%s, %v), want (%s, %v)", item.name, got, hit, item.want, item.hit)
		}
	}
}

func TestARefusedNameIsFilteredAndNotRouted(t *testing.T) {
	router := newFakeRouter()
	blocker := &fakeBlocker{}
	// The default is bypass, so a refusal differs from it and is acted on.
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "ads.example", Direction: DirectionBlock},
	}, DirectionBypass)

	if rules.AnyBypass() {
		t.Error("a refusing rule claimed a bypass, and with it `Table = off`")
	}
	if !rules.AnyRefusal() {
		t.Error("a refusing rule was not seen as one")
	}

	observer := NewObserver(rules, router, nil, blocker)
	answer := []Answer{{
		Name:    "tracker.ads.example",
		Address: netip.MustParseAddr("198.51.100.7"),
		TTL:     time.Minute,
	}}
	observer.Observe(answer)

	destination := netip.MustParsePrefix("198.51.100.7/32")
	if len(router.added) != 0 {
		t.Errorf("a refused name was routed to %v", router.added)
	}
	if len(blocker.refused) != 1 || blocker.refused[0] != destination {
		t.Fatalf("refused = %v, want %v", blocker.refused, destination)
	}

	if applied := observer.Observe(answer); len(applied) != 0 {
		t.Errorf("the same address was refused a second time: %v", applied)
	}
	if len(blocker.refused) != 1 {
		t.Errorf("the same address was refused %d times", len(blocker.refused))
	}
}

func TestARefusalDoesNotExpireWithTheRoutes(t *testing.T) {
	router := newFakeRouter()
	blocker := &fakeBlocker{}
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "ads.example", Direction: DirectionBlock},
	}, DirectionBypass)

	observer := NewObserver(rules, router, nil, blocker)
	now := time.Unix(1_700_000_000, 0)
	observer.now = func() time.Time { return now }
	observer.Observe([]Answer{{
		Name:    "tracker.ads.example",
		Address: netip.MustParseAddr("198.51.100.7"),
		TTL:     time.Minute,
	}})

	now = now.Add(time.Hour)
	if expired := observer.Expire(); len(expired) != 0 {
		t.Errorf("expiry took back %v", expired)
	}
	observer.Observe([]Answer{{
		Name:    "tracker.ads.example",
		Address: netip.MustParseAddr("198.51.100.7"),
		TTL:     time.Minute,
	}})
	if len(blocker.refused) != 1 {
		t.Errorf("the refusal was reinstalled %d times", len(blocker.refused))
	}
}

func TestNewRulesTakeBackOnlyTheRoutesTheyNowSendElsewhere(t *testing.T) {
	kept := Rule{Kind: KindDomain, Value: "kept.example.org", Direction: DirectionTunnel}
	router := newFakeRouter()
	observer := NewObserver(NameRules([]Rule{
		kept,
		{Kind: KindZone, Value: "ru", Direction: DirectionTunnel},
	}, DirectionBypass), router, nil, nil)
	moved := netip.MustParsePrefix("198.51.100.7/32")
	stays := netip.MustParsePrefix("198.51.100.8/32")
	observer.Observe([]Answer{
		{Name: "shop.example.ru", Address: moved.Addr(), TTL: time.Minute},
		{Name: "kept.example.org", Address: stays.Addr(), TTL: time.Minute},
	})

	observer.SetRules(NameRules([]Rule{kept}, DirectionBypass))

	if !slices.Equal(router.removed, []netip.Prefix{moved}) {
		t.Errorf("taken back %v, want only %v", router.removed, moved)
	}
	if _, routed := router.added[stays]; !routed {
		t.Errorf("a route its rule still holds was taken back")
	}
	if direction := observer.Direction("shop.example.ru"); direction != DirectionBypass {
		t.Errorf("the dropped rule still decides: %v", direction)
	}
}

// retainingRouter remembers which routes it was told stand.
type retainingRouter struct {
	*fakeRouter
	standing []Route
}

func (r *retainingRouter) Retain(standing []Route) { r.standing = standing }

// What a router keeps beside its routes — the tunnel gate's open addresses —
// learns which routes stand once new rules have settled, the moved ones gone.
func TestNewRulesTellTheRouterWhichRoutesStand(t *testing.T) {
	router := &retainingRouter{fakeRouter: newFakeRouter()}
	observer := NewObserver(zoneRules(DirectionTunnel, DirectionBypass), router, nil, nil)
	moved := netip.MustParsePrefix("198.51.100.7/32")
	stays := netip.MustParsePrefix("198.51.100.8/32")
	observer.Observe([]Answer{
		{Name: "shop.example.ru", Address: moved.Addr(), TTL: time.Minute},
		{Name: "news.example.ru", Address: stays.Addr(), TTL: time.Minute},
	})

	observer.SetRules(NameRules([]Rule{
		{Kind: KindDomain, Value: "news.example.ru", Direction: DirectionTunnel},
	}, DirectionBypass))

	if want := []Route{{Destination: stays, Direction: DirectionTunnel}}; !slices.Equal(router.standing, want) {
		t.Errorf("told %v stand, want %v", router.standing, want)
	}
}

func TestNewRulesRouteAnAnswerAlreadyHandedOut(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(NameRules([]Rule{
		{Kind: KindDomain, Value: "kept.example.org", Direction: DirectionBypass},
	}, DirectionTunnel), router, nil, nil)
	held := netip.MustParsePrefix("198.51.100.9/32")
	observer.Observe([]Answer{{Name: "cached.example.org", Address: held.Addr(), TTL: time.Hour}})
	if len(router.added) != 0 {
		t.Fatalf("an answer the default carries was routed: %v", router.added)
	}

	observer.SetRules(NameRules([]Rule{
		{Kind: KindDomain, Value: "kept.example.org", Direction: DirectionBypass},
		{Kind: KindDomain, Value: "cached.example.org", Direction: DirectionBypass},
	}, DirectionTunnel))

	if direction, routed := router.added[held]; !routed || direction != DirectionBypass {
		t.Errorf("the address a program holds is routed %v, %v; want past the tunnel", direction, routed)
	}
}

func TestNewRulesLeaveAnAnswerThatRanOutToTheNextOne(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(NameRules(nil, DirectionTunnel), router, nil, nil)
	moment := time.Unix(1_800_000_000, 0)
	observer.now = func() time.Time { return moment }
	observer.Observe([]Answer{{Name: "old.example.org", Address: netip.MustParseAddr("198.51.100.9"), TTL: time.Minute}})

	observer.now = func() time.Time { return moment.Add(time.Minute) }
	observer.SetRules(NameRules([]Rule{
		{Kind: KindDomain, Value: "old.example.org", Direction: DirectionBypass},
	}, DirectionTunnel))

	if len(router.added) != 0 {
		t.Errorf("an answer past its TTL was routed: %v", router.added)
	}
}

func TestARouteNewRulesSendElsewhereIsLaidTheNewWayAtOnce(t *testing.T) {
	router := newFakeRouter()
	blocker := &fakeBlocker{}
	observer := NewObserver(zoneRules(DirectionTunnel, DirectionBypass), router, nil, blocker)
	moved := netip.MustParsePrefix("198.51.100.7/32")
	observer.Observe([]Answer{{Name: "shop.example.ru", Address: moved.Addr(), TTL: time.Minute}})

	observer.SetRules(zoneRules(DirectionBlock, DirectionBypass))

	if _, routed := router.added[moved]; routed {
		t.Error("the route to the tunnel was not taken back")
	}
	if !slices.Equal(blocker.refused, []netip.Prefix{moved}) {
		t.Errorf("refused %v, want %v", blocker.refused, moved)
	}
}

func TestTheAnswersKeptForNewRulesAreBounded(t *testing.T) {
	observer := NewObserver(NameRules(nil, DirectionTunnel), newFakeRouter(), nil, nil)
	for index := range mostRecentAddresses + 10 {
		address := netip.AddrFrom4([4]byte{10, byte(index >> 16), byte(index >> 8), byte(index)})
		observer.Observe([]Answer{{Name: "example.org", Address: address, TTL: time.Minute}})
	}
	for index := range mostRecentNames + 2 {
		observer.Observe([]Answer{{
			Name:    fmt.Sprintf("n%d.example.org", index),
			Address: netip.MustParseAddr("10.0.0.1"),
			TTL:     time.Minute,
		}})
	}

	if len(observer.recent) != mostRecentAddresses {
		t.Errorf("%d addresses kept, want %d", len(observer.recent), mostRecentAddresses)
	}
	if names := observer.recent[netip.MustParsePrefix("10.0.0.1/32")].names; len(names) != mostRecentNames ||
		names[len(names)-1].name != fmt.Sprintf("n%d.example.org", mostRecentNames+1) {
		t.Errorf("kept %v for one address, want the last %d", names, mostRecentNames)
	}
}

func TestAnAnswerWithNoSetOpenIsNotRecorded(t *testing.T) {
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "ads.example", Direction: DirectionBlock},
	}, DirectionBypass)

	applied := NewObserver(rules, newFakeRouter(), nil, nil).Observe([]Answer{{
		Name:    "tracker.ads.example",
		Address: netip.MustParseAddr("198.51.100.7"),
		TTL:     time.Minute,
	}})

	if len(applied) != 0 {
		t.Errorf("an address was reported refused with nothing refusing it: %v", applied)
	}
}

func TestARefusalThatFailedIsRetriedOnTheNextAnswer(t *testing.T) {
	blocker := &fakeBlocker{err: errors.New("the engine said no")}
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "ads.example", Direction: DirectionBlock},
	}, DirectionBypass)

	observer := NewObserver(rules, newFakeRouter(), nil, blocker)
	answer := []Answer{{
		Name:    "tracker.ads.example",
		Address: netip.MustParseAddr("198.51.100.7"),
		TTL:     time.Minute,
	}}

	if applied := observer.Observe(answer); len(applied) != 0 {
		t.Errorf("a refusal that failed was reported as applied: %v", applied)
	}

	blocker.err = nil
	if applied := observer.Observe(answer); len(applied) != 1 {
		t.Fatalf("the second answer refused %d addresses, want 1", len(applied))
	}
	if len(blocker.refused) != 1 {
		t.Errorf("refused = %v", blocker.refused)
	}
}

// fakeBlocker is the set of filters as the observer sees it: whole addresses,
// and the ones refused for some flows alone.
type fakeBlocker struct {
	refused []netip.Prefix
	held    []flowcond.Refusal
	err     error
}

func (b *fakeBlocker) Refuse(destination netip.Prefix, when flowcond.Condition) error {
	if b.err != nil {
		return b.err
	}
	if when.Plain() {
		b.refused = append(b.refused, destination)
	} else {
		b.held = append(b.held, flowcond.Refusal{Prefix: destination, When: when})
	}
	return nil
}

func TestABlockDefaultIsTheTunnel(t *testing.T) {
	if rules := NameRules(nil, DirectionBlock); rules.Default != DirectionTunnel {
		t.Errorf("default %s, want %s", rules.Default, DirectionTunnel)
	}
}

func TestObserveRoutesOnlyWhatDisagreesWithTheDefault(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)

	observer.Observe([]Answer{
		{Name: "www.example.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: 10 * time.Minute},
		{Name: "www.example.com", Address: netip.MustParseAddr("192.0.2.9"), TTL: 10 * time.Minute},
	})

	if len(router.added) != 1 {
		t.Fatalf("added %d routes, want 1: %+v", len(router.added), router.added)
	}
	if direction := router.added[netip.MustParsePrefix("198.51.100.7/32")]; direction != DirectionBypass {
		t.Fatalf("direction %q, want %q", direction, DirectionBypass)
	}
}

func TestObserveHandlesBothFamilies(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)

	observer.Observe([]Answer{
		{Name: "example.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
		{Name: "example.ru", Address: netip.MustParseAddr("2001:db8::7"), TTL: time.Minute},
	})

	if len(router.added) != 2 {
		t.Fatalf("added %d routes, want both families: %+v", len(router.added), router.added)
	}
}

func TestObserveSkipsTheExcludedAddresses(t *testing.T) {
	router := newFakeRouter()
	endpoint := netip.MustParseAddr("203.0.113.10")
	observer := NewObserver(
		zoneRules(DirectionBypass, DirectionTunnel),
		router,
		[]netip.Addr{endpoint},
		nil,
	)

	observer.Observe([]Answer{
		{Name: "vpn.example.ru", Address: endpoint, TTL: time.Minute},
	})

	if len(router.added) != 0 {
		t.Fatalf("routed the server itself: %+v", router.added)
	}
}

func TestObserveDoesNotReinstallTheSameAnswer(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	answer := []Answer{
		{Name: "example.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
	}

	first := observer.Observe(answer)
	second := observer.Observe(answer)

	if len(first) != 1 || len(second) != 0 {
		t.Fatalf("installed %d then %d, want 1 then 0", len(first), len(second))
	}
	if observer.Held().Routes != 1 {
		t.Fatalf("holding %d routes, want 1", observer.Held().Routes)
	}
}

func TestExpireRemovesWhatRanOut(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)

	moment := time.Unix(1_800_000_000, 0)
	observer.now = func() time.Time { return moment }
	observer.Observe([]Answer{
		{Name: "example.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
	})

	observer.now = func() time.Time { return moment.Add(dnswire.MinimumLifetime - time.Second) }
	if removed := observer.Expire(); len(removed) != 0 {
		t.Fatalf("removed %v before the lifetime ran out", removed)
	}

	observer.now = func() time.Time { return moment.Add(dnswire.MaximumLifetime) }
	if removed := observer.Expire(); len(removed) != 1 {
		t.Fatalf("removed %d routes, want 1", len(removed))
	}
	if observer.Held().Routes != 0 {
		t.Fatalf("still holding %d routes", observer.Held().Routes)
	}
}

func TestAnExpiredRouteStaysWhileAConnectionIsOnIt(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	connected := map[netip.Addr]struct{}{netip.MustParseAddr("198.51.100.7"): {}}
	observer.HoldConnected(func() (map[netip.Addr]struct{}, error) { return connected, nil })

	moment := time.Unix(1_800_000_000, 0)
	observer.now = func() time.Time { return moment }
	observer.Observe([]Answer{
		{Name: "example.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
		{Name: "example.ru", Address: netip.MustParseAddr("198.51.100.8"), TTL: time.Minute},
	})

	observer.now = func() time.Time { return moment.Add(dnswire.MaximumLifetime) }
	removed := observer.Expire()
	if len(removed) != 1 || removed[0] != netip.MustParsePrefix("198.51.100.8/32") {
		t.Fatalf("removed %v, want only the route with no connection", removed)
	}
	if holding, ok := observer.HoldingOf(netip.MustParseAddr("198.51.100.7")); !ok || holding.Direction != DirectionBypass {
		t.Fatalf("the connected route reads %+v, %v", holding, ok)
	}

	connected = map[netip.Addr]struct{}{}
	observer.now = func() time.Time { return moment.Add(dnswire.MaximumLifetime + connectionHold) }
	if removed := observer.Expire(); len(removed) != 1 {
		t.Fatalf("removed %v once the connection closed, want its route", removed)
	}
}

func TestATableThatDoesNotArriveLetsRoutesExpireOnTime(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	observer.HoldConnected(func() (map[netip.Addr]struct{}, error) { return nil, errors.New("no table") })

	moment := time.Unix(1_800_000_000, 0)
	observer.now = func() time.Time { return moment }
	observer.Observe([]Answer{
		{Name: "example.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
	})

	observer.now = func() time.Time { return moment.Add(dnswire.MaximumLifetime) }
	if removed := observer.Expire(); len(removed) != 1 {
		t.Fatalf("removed %v, want the route", removed)
	}
}

func TestTheTableIsReadOnlyWhenARouteIsDue(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	reads := 0
	observer.HoldConnected(func() (map[netip.Addr]struct{}, error) {
		reads++
		return nil, nil
	})

	moment := time.Unix(1_800_000_000, 0)
	observer.now = func() time.Time { return moment }
	observer.Observe([]Answer{
		{Name: "example.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
	})
	observer.Expire()

	if reads != 0 {
		t.Fatalf("the table was read %d times with no route due", reads)
	}
}

func TestOneAnswerLaysItsRoutesTogetherAndOneThatFailsAlone(t *testing.T) {
	router := newFakeRouter()
	router.failOn = netip.MustParsePrefix("198.51.100.8/32")
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)

	observer.Observe([]Answer{
		{Name: "example.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
		{Name: "example.ru", Address: netip.MustParseAddr("198.51.100.8"), TTL: time.Minute},
		{Name: "cdn.example.ru", Address: netip.MustParseAddr("198.51.100.9"), TTL: time.Minute},
		{Name: "cdn.example.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
	})

	if router.adds != 1 {
		t.Errorf("one answer laid its routes in %d batches", router.adds)
	}
	if held := observer.Held(); held.Routes != 2 {
		t.Errorf("held %d routes, want the two that went in", held.Routes)
	}
	if missing := observer.Missing(); missing.Now != 1 {
		t.Errorf("%d answers lack their route, want the one that failed", missing.Now)
	}
	holding, _ := observer.HoldingOf(netip.MustParseAddr("198.51.100.7"))
	if holding.Name != "cdn.example.ru" {
		t.Errorf("the address repeated in the answer holds %q, want the name answered last", holding.Name)
	}
}

func TestEachNameOfAnAnswerIsDecidedByItsOwnRules(t *testing.T) {
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "ru", Direction: DirectionBypass},
		{Kind: KindZone, Value: "example", Direction: DirectionBlock, When: flowcond.Condition{Protocol: flowcond.UDP, Ports: "443"}},
	}, DirectionTunnel)
	router, blocker := newFakeRouter(), &fakeBlocker{}
	observer := NewObserver(rules, router, nil, blocker)
	var answers []Answer
	for last, name := range []string{"", "site.ru", "site.example", "site.ru", "site.example", "site.com"} {
		answers = append(answers, Answer{Name: name, Address: netip.AddrFrom4([4]byte{198, 18, 0, byte(last)}), TTL: time.Minute})
	}

	observer.Observe(answers)

	if want := map[netip.Prefix]Direction{
		netip.MustParsePrefix("198.18.0.1/32"): DirectionBypass,
		netip.MustParsePrefix("198.18.0.3/32"): DirectionBypass,
	}; !maps.Equal(router.added, want) {
		t.Errorf("routed %v, want %v", router.added, want)
	}
	if held := observer.Held(); held.Refusals != 2 {
		t.Errorf("held %d refusals, want one for each address of the held name", held.Refusals)
	}
}

func TestOneSweepTakesItsExpiredRoutesBackTogether(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	moment := time.Unix(1_800_000_000, 0)
	observer.now = func() time.Time { return moment }
	observer.Observe([]Answer{
		{Name: "a.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
		{Name: "b.ru", Address: netip.MustParseAddr("198.51.100.8"), TTL: time.Minute},
	})

	observer.now = func() time.Time { return moment.Add(dnswire.MaximumLifetime) }
	observer.Expire()

	if router.removals != 1 || len(router.removed) != 2 {
		t.Errorf("took back %d routes in %d batches, want 2 in one", len(router.removed), router.removals)
	}
}

func TestAnExpiredRouteThatWouldNotComeAwayIsTakenAwayLater(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	moment := time.Unix(1_800_000_000, 0)
	observer.now = func() time.Time { return moment }
	stuck := netip.MustParsePrefix("198.51.100.7/32")
	observer.Observe([]Answer{
		{Name: "a.ru", Address: stuck.Addr(), TTL: time.Minute},
		{Name: "b.ru", Address: netip.MustParseAddr("198.51.100.8"), TTL: time.Minute},
	})

	router.stuck = map[netip.Prefix]bool{stuck: true}
	observer.now = func() time.Time { return moment.Add(dnswire.MaximumLifetime) }
	if removed := observer.Expire(); len(removed) != 1 || removed[0] == stuck {
		t.Fatalf("removed %v, want only the route that came away", removed)
	}

	router.stuck = nil
	if removed := observer.Expire(); !slices.Equal(removed, []netip.Prefix{stuck}) {
		t.Fatalf("the retry removed %v, want %v", removed, stuck)
	}
	if _, standing := router.added[stuck]; standing {
		t.Error("the route still stands")
	}
}

func TestARouteNewRulesTookBackIsTriedAgainUnlessLaidAnew(t *testing.T) {
	address := netip.MustParseAddr("198.51.100.7")
	destination := netip.PrefixFrom(address, 32)
	for _, laidAnew := range []bool{false, true} {
		t.Run(fmt.Sprint("laid anew ", laidAnew), func(t *testing.T) {
			router := newFakeRouter()
			observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
			observer.Observe([]Answer{{Name: "shop.example.ru", Address: address, TTL: time.Minute}})

			router.stuck = map[netip.Prefix]bool{destination: true}
			observer.SetRules(zoneRules(DirectionTunnel, DirectionTunnel))
			router.stuck = nil
			if laidAnew {
				observer.SetRules(zoneRules(DirectionBypass, DirectionTunnel))
			}
			observer.Expire()

			_, standing := router.added[destination]
			if standing != laidAnew {
				t.Errorf("the route stands %v, want %v", standing, laidAnew)
			}
		})
	}
}

// A move of the network clears the routes in one go, one left behind would carry the address the old way.
func TestARouteAMoveTookBackIsTriedAgainUnlessLaidAnew(t *testing.T) {
	address := netip.MustParseAddr("198.51.100.7")
	destination := netip.PrefixFrom(address, 32)
	for _, laidAnew := range []bool{false, true} {
		t.Run(fmt.Sprint("laid anew ", laidAnew), func(t *testing.T) {
			router := newFakeRouter()
			observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
			observer.Observe([]Answer{{Name: "shop.example.ru", Address: address, TTL: time.Minute}})

			router.stuck = map[netip.Prefix]bool{destination: true}
			observer.Clear()
			router.stuck = nil
			if laidAnew {
				observer.Observe([]Answer{{Name: "shop.example.ru", Address: address, TTL: time.Minute}})
			}
			observer.Expire()

			_, standing := router.added[destination]
			if standing != laidAnew {
				t.Errorf("the route stands %v, want %v", standing, laidAnew)
			}
		})
	}
}

func TestAShorterAnswerDoesNotCutShortTheRouteAlreadyPromised(t *testing.T) {
	address := netip.MustParseAddr("198.51.100.7")
	for _, second := range []string{"example.ru", "cdn.example.ru"} {
		t.Run(second, func(t *testing.T) {
			observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)
			moment := time.Unix(1_800_000_000, 0)
			observer.now = func() time.Time { return moment }
			observer.Observe([]Answer{{Name: "example.ru", Address: address, TTL: dnswire.MaximumLifetime}})

			observer.now = func() time.Time { return moment.Add(time.Minute) }
			observer.Observe([]Answer{{Name: second, Address: address, TTL: 30 * time.Second}})

			observer.now = func() time.Time { return moment.Add(dnswire.MaximumLifetime - time.Second) }
			if removed := observer.Expire(); len(removed) != 0 {
				t.Fatalf("removed %v before the first answer's lifetime ran out", removed)
			}
			observer.now = func() time.Time { return moment.Add(dnswire.MaximumLifetime) }
			if removed := observer.Expire(); len(removed) != 1 {
				t.Fatalf("removed %d routes, want 1", len(removed))
			}
		})
	}
}

// slowBlocker takes its time over a refusal, as a WFP transaction does.
type slowBlocker struct{ fakeBlocker }

func (b *slowBlocker) Refuse(destination netip.Prefix, when flowcond.Condition) error {
	time.Sleep(20 * time.Millisecond)
	return b.fakeBlocker.Refuse(destination, when)
}

func TestWhatTheAnswersHeldIsMeasuredPastTheirExpiry(t *testing.T) {
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "ru", Direction: DirectionBypass},
		{Kind: KindZone, Value: "ads.example", Direction: DirectionBlock},
	}, DirectionTunnel)
	observer := NewObserver(rules, newFakeRouter(), nil, &slowBlocker{})
	moment := time.Unix(1_800_000_000, 0)
	observer.now = func() time.Time { return moment }

	observer.Observe([]Answer{
		{Name: "one.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
		{Name: "two.ru", Address: netip.MustParseAddr("198.51.100.8"), TTL: time.Minute},
		{Name: "tracker.ads.example", Address: netip.MustParseAddr("203.0.113.9"), TTL: time.Minute},
	})
	observer.now = func() time.Time { return moment.Add(dnswire.MaximumLifetime) }
	observer.Expire()

	held := observer.Held()
	if held.Routes != 0 || held.MostRoutes != 2 || held.Refusals != 1 {
		t.Errorf("held %+v, want no routes now, two at most and one refusal", held)
	}
	if held.Slowest < 20*time.Millisecond {
		t.Errorf("the slowest change took %v, want the refusal's 20ms", held.Slowest)
	}
}

func TestAnAddressNamesGoingDifferentWaysShareIsCountedAndKeepsItsRoute(t *testing.T) {
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "ru", Direction: DirectionBypass},
		{Kind: KindZone, Value: "ads.example", Direction: DirectionBlock},
	}, DirectionTunnel)
	router := newFakeRouter()
	observer := NewObserver(rules, router, nil, &fakeBlocker{})
	shared := netip.MustParseAddr("198.51.100.7")
	refused := netip.MustParseAddr("203.0.113.9")

	observer.Observe([]Answer{
		{Name: "one.ru", Address: shared, TTL: time.Minute},
		{Name: "two.ru", Address: shared, TTL: time.Minute},
		{Name: "tracker.ads.example", Address: refused, TTL: time.Minute},
	})
	if held := observer.Held(); held.Shared != 0 {
		t.Fatalf("names going one way counted %d shared addresses", held.Shared)
	}

	observer.Observe([]Answer{
		{Name: "cdn.example.com", Address: shared, TTL: time.Minute},
		{Name: "cdn.example.com", Address: refused, TTL: time.Minute},
	})
	if held := observer.Held(); held.Shared != 2 {
		t.Errorf("held %+v, want both addresses shared", held)
	}
	if direction := router.added[netip.PrefixFrom(shared, 32)]; direction != DirectionBypass {
		t.Errorf("the default's answer moved the route to %q", direction)
	}

	holding, found := observer.HoldingOf(shared)
	if !found || holding != (Holding{Direction: DirectionBypass, Name: "two.ru"}) {
		t.Errorf("holding = %+v, %v; want the bypass two.ru laid", holding, found)
	}
	holding, found = observer.HoldingOf(refused)
	if !found || holding != (Holding{Direction: DirectionBlock, Name: "tracker.ads.example"}) {
		t.Errorf("holding = %+v, %v; want the refusal", holding, found)
	}
	if _, found := observer.HoldingOf(netip.MustParseAddr("192.0.2.1")); found {
		t.Error("an address no answer laid is held")
	}
}

func TestClampTTLsCapsARoutedAnswerToItsRoute(t *testing.T) {
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)
	moment := time.Unix(1_700_000_000, 0)
	observer.now = func() time.Time { return moment }

	response := new(dns.Msg)
	response.SetQuestion("example.ru.", dns.TypeA)
	response.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "example.ru.", Rrtype: dns.TypeA, Ttl: 3600},
			A:   net.ParseIP("198.51.100.7"),
		},
	}

	observer.Observe(answersOf(response))
	observer.ClampTTLs(response)

	got := response.Answer[0].Header().Ttl
	if want := uint32(dnswire.MaximumLifetime / time.Second); got != want {
		t.Errorf("TTL = %d, want it capped to the route lifetime %d", got, want)
	}
}

func TestClampTTLsCapsTheCNAMEBeforeARoutedAnswer(t *testing.T) {
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)
	moment := time.Unix(1_700_000_000, 0)
	observer.now = func() time.Time { return moment }

	// The target matches no rule, so a stub that outlived the address on the alias would route it by default.
	response := new(dns.Msg)
	response.SetQuestion("example.ru.", dns.TypeA)
	response.Answer = []dns.RR{
		&dns.CNAME{
			Hdr:    dns.RR_Header{Name: "example.ru.", Rrtype: dns.TypeCNAME, Ttl: 86400},
			Target: "example.ru.cdn.example.net.",
		},
		&dns.A{
			Hdr: dns.RR_Header{Name: "example.ru.cdn.example.net.", Rrtype: dns.TypeA, Ttl: 3600},
			A:   net.ParseIP("198.51.100.7"),
		},
	}

	observer.Observe(answersOf(response))
	observer.ClampTTLs(response)

	want := uint32(dnswire.MaximumLifetime / time.Second)
	if got := response.Answer[0].Header().Ttl; got != want {
		t.Errorf("CNAME TTL = %d, want it capped with its address to %d", got, want)
	}
}

func TestClampTTLsLeavesAnUnroutedAnswerAlone(t *testing.T) {
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)

	// A name on the default direction holds no route, so its cache is free to outlive one.
	response := new(dns.Msg)
	response.SetQuestion("example.com.", dns.TypeA)
	response.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Ttl: 3600},
			A:   net.ParseIP("192.0.2.9"),
		},
	}

	observer.Observe(answersOf(response))
	observer.ClampTTLs(response)

	if got := response.Answer[0].Header().Ttl; got != 3600 {
		t.Errorf("TTL = %d, want the default-direction answer left at 3600", got)
	}
}

func TestClearTakesEverythingBack(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	observer.Observe([]Answer{
		{Name: "a.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
		{Name: "b.ru", Address: netip.MustParseAddr("198.51.100.8"), TTL: time.Minute},
	})

	observer.Clear()

	if observer.Held().Routes != 0 || len(router.added) != 0 {
		t.Fatalf("left %d routes behind", observer.Held().Routes)
	}
	if len(router.removed) != 2 {
		t.Fatalf("removed %d routes, want 2", len(router.removed))
	}
}

func TestClearIsIdempotent(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	observer.Observe([]Answer{
		{Name: "a.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
	})

	observer.Clear()
	observer.Clear()

	if len(router.removed) != 1 {
		t.Fatalf("removed %d times, want 1", len(router.removed))
	}
}

func TestARouteThatCouldNotBeAddedIsNotRemembered(t *testing.T) {
	router := newFakeRouter()
	router.failOn = netip.MustParsePrefix("198.51.100.7/32")
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)

	observer.Observe([]Answer{
		{Name: "example.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
	})

	if observer.Held().Routes != 0 {
		t.Fatalf("remembered a route that was never installed")
	}
}

func TestAnswersFollowTheCnameChainBackToTheNameAsked(t *testing.T) {
	response := new(dns.Msg)
	response.SetQuestion("www.example.ru.", dns.TypeA)
	response.Answer = []dns.RR{
		&dns.CNAME{
			Hdr:    dns.RR_Header{Name: "www.example.ru.", Rrtype: dns.TypeCNAME, Ttl: 60},
			Target: "edge.cdn.example.net.",
		},
		&dns.A{
			Hdr: dns.RR_Header{Name: "edge.cdn.example.net.", Rrtype: dns.TypeA, Ttl: 60},
			A:   net.ParseIP("198.51.100.7"),
		},
	}

	answers := answersOf(response)

	if len(answers) != 1 {
		t.Fatalf("read %d answers, want 1", len(answers))
	}
	if answers[0].Name != "www.example.ru" {
		t.Fatalf("name %q, want the name that was asked for", answers[0].Name)
	}
	if answers[0].TTL != time.Minute {
		t.Fatalf("ttl %s, want a minute", answers[0].TTL)
	}
}

// httpsAnswer is an HTTPS record of [owner] pointing at [target], with hints.
func httpsAnswer(owner, target string, priority uint16, hints ...string) *dns.HTTPS {
	record := &dns.HTTPS{SVCB: dns.SVCB{
		Hdr:      dns.RR_Header{Name: owner, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
		Priority: priority,
		Target:   target,
	}}
	var v4, v6 []net.IP
	for _, hint := range hints {
		if ip := net.ParseIP(hint); ip.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	if len(v4) > 0 {
		record.Value = append(record.Value, &dns.SVCBIPv4Hint{Hint: v4})
	}
	if len(v6) > 0 {
		record.Value = append(record.Value, &dns.SVCBIPv6Hint{Hint: v6})
	}
	return record
}

func addressRecord(owner, address string, ttl uint32) dns.RR {
	ip := net.ParseIP(address)
	if ip.To4() != nil {
		return &dns.A{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Ttl: ttl}, A: ip}
	}
	return &dns.AAAA{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeAAAA, Ttl: ttl}, AAAA: ip}
}

func addressesOf(answers []Answer) map[netip.Addr]string {
	named := map[netip.Addr]string{}
	for _, answer := range answers {
		named[answer.Address] = answer.Name
	}
	return named
}

// A client may connect by the hints, or by the target's addresses the answer carries,
// before it asks for A or AAAA. An address nothing leads to from the name asked is not the name's.
func TestAnswersCountTheHintsAndTheTargetsAddresses(t *testing.T) {
	response := new(dns.Msg)
	response.SetQuestion("example.ru.", dns.TypeHTTPS)
	response.Answer = []dns.RR{httpsAnswer("example.ru.", "edge.example.net.", 1, "198.51.100.7", "2001:db8::7")}
	response.Extra = []dns.RR{
		addressRecord("edge.example.net.", "198.51.100.8", 60),
		addressRecord("elsewhere.example.com.", "192.0.2.9", 60),
	}

	answers := answersOf(response)

	want := map[netip.Addr]string{
		netip.MustParseAddr("198.51.100.7"): "example.ru",
		netip.MustParseAddr("2001:db8::7"):  "example.ru",
		netip.MustParseAddr("198.51.100.8"): "example.ru",
	}
	if got := addressesOf(answers); !maps.Equal(got, want) {
		t.Fatalf("read %v, want %v", got, want)
	}
	for _, answer := range answers {
		wantTTL := 5 * time.Minute
		if answer.Address == netip.MustParseAddr("198.51.100.8") {
			wantTTL = time.Minute
		}
		if answer.TTL != wantTTL {
			t.Errorf("%s lasts %s, want the %s of its record", answer.Address, answer.TTL, wantTTL)
		}
	}
}

func TestAnAliasModeTargetLeadsToItsAddresses(t *testing.T) {
	response := new(dns.Msg)
	response.SetQuestion("example.ru.", dns.TypeHTTPS)
	response.Answer = []dns.RR{httpsAnswer("example.ru.", "pool.example.net.", 0)}
	response.Extra = []dns.RR{addressRecord("pool.example.net.", "2001:db8::9", 60)}

	got := addressesOf(answersOf(response))

	if want := map[netip.Addr]string{netip.MustParseAddr("2001:db8::9"): "example.ru"}; !maps.Equal(got, want) {
		t.Fatalf("read %v, want %v", got, want)
	}
}

func TestTheHintsBehindACNAMECountForTheNameAsked(t *testing.T) {
	response := new(dns.Msg)
	response.SetQuestion("www.example.ru.", dns.TypeHTTPS)
	response.Answer = []dns.RR{
		&dns.CNAME{
			Hdr:    dns.RR_Header{Name: "www.example.ru.", Rrtype: dns.TypeCNAME, Ttl: 60},
			Target: "edge.cdn.example.net.",
		},
		httpsAnswer("edge.cdn.example.net.", ".", 1, "198.51.100.7"),
	}

	got := addressesOf(answersOf(response))

	if want := map[netip.Addr]string{netip.MustParseAddr("198.51.100.7"): "www.example.ru"}; !maps.Equal(got, want) {
		t.Fatalf("read %v, want %v", got, want)
	}
}

func TestAChainThatLoopsEnds(t *testing.T) {
	response := new(dns.Msg)
	response.SetQuestion("a.example.ru.", dns.TypeHTTPS)
	response.Answer = []dns.RR{
		httpsAnswer("a.example.ru.", "b.example.ru.", 1, "198.51.100.7"),
		&dns.CNAME{
			Hdr:    dns.RR_Header{Name: "b.example.ru.", Rrtype: dns.TypeCNAME, Ttl: 60},
			Target: "a.example.ru.",
		},
	}

	if answers := answersOf(response); len(answers) != 1 {
		t.Fatalf("read %d answers, want the one hint", len(answers))
	}
}

// The hint is routed as an A answer would be, and the record and the
// additional address are capped by the routes they hold.
func TestAHintedAddressIsRoutedAndItsRecordCapped(t *testing.T) {
	router := newFakeRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	moment := time.Unix(1_700_000_000, 0)
	observer.now = func() time.Time { return moment }
	response := new(dns.Msg)
	response.SetQuestion("example.ru.", dns.TypeHTTPS)
	https := httpsAnswer("example.ru.", "edge.example.net.", 1, "198.51.100.7")
	https.Hdr.Ttl = 86400
	response.Answer = []dns.RR{https}
	response.Extra = []dns.RR{addressRecord("edge.example.net.", "198.51.100.8", 86400)}

	observer.Observe(answersOf(response))
	observer.ClampTTLs(response)

	for _, address := range []string{"198.51.100.7/32", "198.51.100.8/32"} {
		if router.added[netip.MustParsePrefix(address)] != DirectionBypass {
			t.Errorf("%s was not routed past the tunnel: %v", address, router.added)
		}
	}
	want := uint32(dnswire.MaximumLifetime / time.Second)
	if got := response.Answer[0].Header().Ttl; got != want {
		t.Errorf("HTTPS TTL = %d, want it capped to %d", got, want)
	}
	if got := response.Extra[0].Header().Ttl; got != want {
		t.Errorf("additional TTL = %d, want it capped to %d", got, want)
	}
}

func TestAnAliasModeRecordIsCappedByTheRoutesOfItsTarget(t *testing.T) {
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)
	moment := time.Unix(1_700_000_000, 0)
	observer.now = func() time.Time { return moment }
	response := new(dns.Msg)
	response.SetQuestion("example.ru.", dns.TypeHTTPS)
	alias := httpsAnswer("example.ru.", "pool.example.net.", 0)
	alias.Hdr.Ttl = 86400
	response.Answer = []dns.RR{alias}
	response.Extra = []dns.RR{
		addressRecord("pool.example.net.", "198.51.100.9", 86400),
		addressRecord("pool.example.net.", "2001:db8::9", 86400),
	}

	observer.Observe(answersOf(response))
	observer.ClampTTLs(response)

	want := uint32(dnswire.MaximumLifetime / time.Second)
	if got := response.Answer[0].Header().Ttl; got != want {
		t.Errorf("AliasMode TTL = %d, want it capped with its target's addresses to %d", got, want)
	}
}

// Without the session's decision the name rules alone say where an answer's
// flows go. With it, they say nothing the session does not.
func TestExposureIsTheSessionsDecisionWhereThereIsOne(t *testing.T) {
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)
	hints := []netip.Addr{netip.MustParseAddr("198.51.100.7")}

	if !observer.Exposed("example.ru", hints) || observer.Exposed("example.com", hints) {
		t.Fatal("without a decision the name rules did not decide")
	}
	var asked []netip.Addr
	observer.DecideExposureBy(func(name string, given []netip.Addr) bool {
		asked = given
		return name == "example.com"
	})
	if !observer.Exposed("example.com", hints) || observer.Exposed("example.ru", hints) {
		t.Error("the session's decision was not the answer")
	}
	if !slices.Equal(asked, hints) {
		t.Errorf("the decision was given %v, want the hints", asked)
	}
}

func TestAnswersIgnoreEverythingButAddresses(t *testing.T) {
	response := new(dns.Msg)
	response.SetQuestion("example.ru.", dns.TypeMX)
	response.Answer = []dns.RR{
		&dns.MX{
			Hdr: dns.RR_Header{Name: "example.ru.", Rrtype: dns.TypeMX, Ttl: 60},
			Mx:  "mail.example.ru.",
		},
	}

	if answers := answersOf(response); len(answers) != 0 {
		t.Fatalf("read %d answers from a response with no addresses", len(answers))
	}
}

func TestAnswersOfNothing(t *testing.T) {
	if answers := answersOf(nil); answers != nil {
		t.Fatalf("read answers from no response at all")
	}
	if answers := answersOf(new(dns.Msg)); answers != nil {
		t.Fatalf("read answers from a response with no question")
	}
}

func TestUpstreamGetsAPortWhenItHasNone(t *testing.T) {
	got := withPort([]string{"1.1.1.1", "1.0.0.1:5353", "", "2001:db8::1"})
	want := []string{"1.1.1.1:53", "1.0.0.1:5353", "[2001:db8::1]:53"}

	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

type recordingWriter struct {
	dns.ResponseWriter
	written *dns.Msg
}

func (w *recordingWriter) WriteMsg(message *dns.Msg) error {
	w.written = message
	return nil
}

func (w *recordingWriter) LocalAddr() net.Addr  { return &net.UDPAddr{} }
func (w *recordingWriter) RemoteAddr() net.Addr { return &net.UDPAddr{} }

func TestAnUpstreamThatDoesNotAnswerIsNotFatal(t *testing.T) {
	server := &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		// Reserved for documentation, so nothing is listening and nothing will.
		servers: routedNormally(withPort([]string{"192.0.2.1"})),
		client:  &dns.Client{Timeout: 50 * time.Millisecond},
		stopped: make(chan struct{}),
	}

	request := new(dns.Msg)
	request.SetQuestion("example.ru.", dns.TypeA)
	writer := &recordingWriter{}

	server.handle(writer, request)

	if writer.written == nil {
		t.Fatal("nothing was answered at all")
	}
	if writer.written.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %d, want a server failure", writer.written.Rcode)
	}
}

func TestClosingDoesNotWaitOutAQuestionInFlight(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port to listen on: %v", err)
	}
	defer silent.Close()
	server := &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		servers:  routedNormally([]string{silent.LocalAddr().String()}),
		client:   &dns.Client{Timeout: 10 * time.Second},
		stopped:  make(chan struct{}),
	}
	request := new(dns.Msg)
	request.SetQuestion("example.ru.", dns.TypeA)
	answered := make(chan struct{})
	go func() {
		server.handle(&recordingWriter{}, request)
		close(answered)
	}()
	_ = silent.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := silent.ReadFrom(make([]byte, 512)); err != nil {
		t.Fatalf("the question never reached the silent server: %v", err)
	}

	server.Close()

	select {
	case <-answered:
	case <-time.After(time.Second):
		t.Fatal("the question outlived the resolver by its whole timeout")
	}
}

func TestASilentFirstServerCostsOnlyTheFirstQueryTheStagger(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port to listen on: %v", err)
	}
	defer silent.Close()
	answering := startUpstream(t, insideTheTunnel)
	const stagger = 100 * time.Millisecond
	server := &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		servers:  routedNormally([]string{silent.LocalAddr().String(), answering.address}),
		client:   &dns.Client{Timeout: 10 * time.Second},
		stagger:  stagger,
		stopped:  make(chan struct{}),
	}

	started := time.Now()
	if answer := ask(server, "first.example.com"); answer == nil || answer.Rcode != dns.RcodeSuccess {
		t.Fatalf("the first query was answered %v, want the second server's answer", answer)
	}
	if elapsed := time.Since(started); elapsed >= 5*stagger {
		t.Errorf("the first query took %v, waiting on the silent server past the stagger", elapsed)
	}
	started = time.Now()
	if answer := ask(server, "second.example.com"); answer == nil || answer.Rcode != dns.RcodeSuccess {
		t.Fatalf("the second query was answered %v", answer)
	}
	if elapsed := time.Since(started); elapsed >= stagger {
		t.Errorf("the second query took %v, waiting on the silent server again", elapsed)
	}
	if spare := server.Activity().Spare; spare != 2 {
		t.Errorf("%d answers were counted as the spare's, want 2", spare)
	}
}

func TestALostDatagramIsSentAgainToTheSameResolver(t *testing.T) {
	lossy, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port to listen on: %v", err)
	}
	defer lossy.Close()
	var received atomic.Int64
	go func() {
		buffer := make([]byte, 1500)
		for {
			count, from, err := lossy.ReadFrom(buffer)
			if err != nil {
				return
			}
			if received.Add(1) == 1 {
				continue
			}
			question := new(dns.Msg)
			if question.Unpack(buffer[:count]) != nil {
				continue
			}
			answer := new(dns.Msg)
			answer.SetReply(question)
			packet, _ := answer.Pack()
			_, _ = lossy.WriteTo(packet, from)
		}
	}()
	server := &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		servers:  routedNormally([]string{lossy.LocalAddr().String()}),
		client:   &dns.Client{Timeout: 4 * time.Second},
		stopped:  make(chan struct{}),
	}

	started := time.Now()
	if answer := ask(server, "example.com"); answer == nil || answer.Rcode != dns.RcodeSuccess {
		t.Fatalf("answered %v, want the answer to the datagram sent again", answer)
	}
	if elapsed := time.Since(started); elapsed >= 2*exchange.Resend {
		t.Errorf("the question took %v, waiting past the first resend", elapsed)
	}
	if count := received.Load(); count != 2 {
		t.Errorf("the resolver heard the question %d times, want 2", count)
	}
}

func TestAQuestionIsGivenUpWhenItsBudgetRunsOutAcrossAddresses(t *testing.T) {
	first, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port to listen on: %v", err)
	}
	defer first.Close()
	second, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port to listen on: %v", err)
	}
	defer second.Close()
	const budget = 300 * time.Millisecond
	server := &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		servers:  routedNormally([]string{first.LocalAddr().String(), second.LocalAddr().String()}),
		client:   &dns.Client{Timeout: 10 * time.Second},
		budget:   budget,
		stopped:  make(chan struct{}),
	}

	started := time.Now()
	if answer := ask(server, "example.com"); answer == nil || answer.Rcode != dns.RcodeServerFailure {
		t.Fatalf("answered %v, want a server failure", answer)
	}
	if elapsed := time.Since(started); elapsed > 3*budget {
		t.Errorf("the question took %v, past its budget of %v", elapsed, budget)
	}
}

func TestAQuestionPastTheLimitInFlightIsTurnedAwayAtOnce(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port to listen on: %v", err)
	}
	defer silent.Close()
	server := &Server{
		observer:   NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		servers:    routedNormally([]string{silent.LocalAddr().String()}),
		client:     &dns.Client{Timeout: 10 * time.Second},
		mostActive: 2,
		stopped:    make(chan struct{}),
	}
	answered := make(chan struct{}, 2)
	for range 2 {
		go func() {
			ask(server, "held.example.com")
			answered <- struct{}{}
		}()
	}
	for deadline := time.Now().Add(time.Second); server.active.Load() < 2; {
		if time.Now().After(deadline) {
			t.Fatal("the first two questions never went out")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if answer := ask(server, "third.example.com"); answer == nil || answer.Rcode != dns.RcodeServerFailure {
		t.Fatalf("the third question was answered %v, want a server failure", answer)
	}
	if len(answered) != 0 {
		t.Error("the third question was answered only once the first two were let go")
	}
	if server.turnedAway.Load() != 1 {
		t.Errorf("%d questions were counted as turned away, want 1", server.turnedAway.Load())
	}

	server.Close()
	for range 2 {
		<-answered
	}
	if server.active.Load() != 0 {
		t.Errorf("%d questions are still counted in flight after all were answered", server.active.Load())
	}
}

func TestANewNetworkAsksTheFirstServerFirstAgain(t *testing.T) {
	first := startUpstream(t, insideTheTunnel)
	second := startUpstream(t, onTheNetwork)
	server := &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		servers:  routedNormally([]string{first.address, second.address}),
		client:   &dns.Client{Timeout: time.Second},
		stopped:  make(chan struct{}),
	}
	server.order.Failed(server.order.Generation(), server.servers[0])

	server.SetLocal(nil, nil)

	if got := answerFor(t, server, "www.example.com"); got != insideTheTunnel {
		t.Errorf("answered %s after a network change, want the first server", got)
	}
	if spare := server.Activity().Spare; spare != 0 {
		t.Errorf("%d answers of the first server were counted as the spare's", spare)
	}
}

func TestAnAnswerOfTheNetworkLeftIsAskedAgainOnTheNewOne(t *testing.T) {
	const onTheOldNetwork = "203.0.113.8"
	inside := startUpstream(t, insideTheTunnel)
	left := startUpstream(t, onTheOldNetwork)
	joined := startUpstream(t, onTheNetwork)
	router := newFakeRouter()
	server := &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil),
		upstream: Upstream{Local: true},
		servers:  routedNormally(withPort([]string{inside.address})),
		client:   &dns.Client{Timeout: time.Second},
		local:    []upstreamAddress{systemProxy(left)},
		stopped:  make(chan struct{}),
	}
	release := left.hold()

	answered := make(chan *dns.Msg, 1)
	go func() { answered <- ask(server, "www.example.ru") }()
	for deadline := time.Now().Add(time.Second); len(left.names()) == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the resolver of the first network was never asked")
		}
		time.Sleep(time.Millisecond)
	}
	server.MoveTo(nil, nil)
	server.mutex.Lock()
	server.local = []upstreamAddress{systemProxy(joined)}
	server.mutex.Unlock()
	close(release)

	answer := <-answered
	if answer == nil || len(answer.Answer) == 0 {
		t.Fatalf("the name was not answered: %v", answer)
	}
	if got := answer.Answer[0].(*dns.A).A.String(); got != onTheNetwork {
		t.Errorf("answered %s after the move, want the resolver of the new network", got)
	}
	if _, routed := router.added[netip.MustParsePrefix(onTheOldNetwork+"/32")]; routed {
		t.Error("an answer of the network left was routed after the move")
	}
	if _, routed := router.added[netip.MustParsePrefix(onTheNetwork+"/32")]; !routed {
		t.Error("the answer of the new network was not routed")
	}
}

func TestALateRefusalOfTheNetworkLeftIsAskedAgainOnTheNewOne(t *testing.T) {
	for _, rcode := range []int{dns.RcodeRefused, dns.RcodeServerFailure} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			inside := startUpstream(t, insideTheTunnel)
			left := startUpstream(t, "203.0.113.8")
			left.answerWith(rcode)
			joined := startUpstream(t, onTheNetwork)
			server := &Server{
				observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
				upstream: Upstream{Local: true},
				servers:  routedNormally(withPort([]string{inside.address})),
				client:   &dns.Client{Timeout: time.Second},
				local:    []upstreamAddress{systemProxy(left)},
				stopped:  make(chan struct{}),
			}
			release := left.hold()

			answered := make(chan *dns.Msg, 1)
			go func() { answered <- ask(server, "www.example.ru") }()
			for deadline := time.Now().Add(time.Second); len(left.names()) == 0; {
				if time.Now().After(deadline) {
					t.Fatal("the resolver of the first network was never asked")
				}
				time.Sleep(time.Millisecond)
			}
			server.MoveTo(nil, nil)
			server.mutex.Lock()
			server.local = []upstreamAddress{systemProxy(joined)}
			server.mutex.Unlock()
			close(release)

			answer := <-answered
			if answer == nil || answer.Rcode != dns.RcodeSuccess || len(answer.Answer) == 0 {
				t.Fatalf("the refusal of the network left stood after the move: %v", answer)
			}
			if got := answer.Answer[0].(*dns.A).A.String(); got != onTheNetwork {
				t.Errorf("answered %s after the move, want the resolver of the new network", got)
			}
		})
	}
}

func TestARefusalOfTheNetworkStillHereIsPassedOn(t *testing.T) {
	inside := startUpstream(t, insideTheTunnel)
	local := startUpstream(t, onTheNetwork)
	local.answerWith(dns.RcodeRefused)
	server := &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		upstream: Upstream{Local: true},
		servers:  routedNormally(withPort([]string{inside.address})),
		client:   &dns.Client{Timeout: time.Second},
		local:    []upstreamAddress{{address: local.address, local: true}},
		stopped:  make(chan struct{}),
	}

	answer := ask(server, "www.example.ru")

	if answer == nil || answer.Rcode != dns.RcodeRefused {
		t.Fatalf("got %v, want the resolver's own refusal", answer)
	}
	if asked := len(local.names()); asked != 1 {
		t.Errorf("the resolver was asked %d times, want once", asked)
	}
}

// fakeUpstream answers everything with one address and records what it was asked.
type fakeUpstream struct {
	address string

	mutex sync.Mutex
	asked []string
	// held keeps every answer back until it is closed.
	held chan struct{}
	// rcode, when set, is answered instead of the address.
	rcode int
}

// systemProxy is [upstream] as [Server.SetLocal] lists a resolver on this machine.
func systemProxy(upstream *fakeUpstream) upstreamAddress {
	proxy := reachedBy(netip.MustParseAddr("127.0.0.1"))
	proxy.address = upstream.address
	return proxy
}

func startUpstream(t *testing.T, answer string) *fakeUpstream {
	t.Helper()
	connection, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port to listen on: %v", err)
	}

	upstream := &fakeUpstream{address: connection.LocalAddr().String()}
	server := &dns.Server{
		PacketConn: connection,
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			upstream.mutex.Lock()
			upstream.asked = append(upstream.asked, canonical(request.Question[0].Name))
			held, rcode := upstream.held, upstream.rcode
			upstream.mutex.Unlock()
			if held != nil {
				<-held
			}

			response := new(dns.Msg)
			response.SetReply(request)
			if rcode != dns.RcodeSuccess {
				response.Rcode = rcode
				_ = writer.WriteMsg(response)
				return
			}
			response.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{
					Name:   request.Question[0].Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    60,
				},
				A: net.ParseIP(answer),
			}}
			_ = writer.WriteMsg(response)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return upstream
}

// answerWith has every later answer carry [rcode] instead of the address.
// It is set under the lock the handler reads it with.
func (u *fakeUpstream) answerWith(rcode int) {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	u.rcode = rcode
}

// hold keeps the answers back until the returned channel is closed.
func (u *fakeUpstream) hold() chan struct{} {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	u.held = make(chan struct{})
	return u.held
}

func (u *fakeUpstream) names() []string {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	return append([]string(nil), u.asked...)
}

func serverOn(upstream *fakeUpstream) *Server {
	return &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		servers:  routedNormally(withPort([]string{upstream.address})),
		client:   &dns.Client{Timeout: time.Second},
		stopped:  make(chan struct{}),
	}
}

func ask(server *Server, name string) *dns.Msg {
	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn(name), dns.TypeA)
	writer := &recordingWriter{}
	server.handle(writer, request)
	return writer.written
}

func TestTheCanaryIsRefusedAndNeverLeavesTheMachine(t *testing.T) {
	upstream := startUpstream(t, "198.51.100.7")
	server := serverOn(upstream)

	for _, name := range []string{"use-application-dns.net", "sub.use-application-dns.net"} {
		answer := ask(server, name)
		if answer == nil {
			t.Fatalf("%s was not answered at all", name)
		}
		if answer.Rcode != dns.RcodeNameError {
			t.Errorf("%s: rcode %d, want NXDOMAIN", name, answer.Rcode)
		}
		if len(answer.Answer) != 0 {
			t.Errorf("%s: answered with %d records", name, len(answer.Answer))
		}
	}
	if asked := upstream.names(); len(asked) != 0 {
		t.Fatalf("the canary reached the upstream resolver as %v", asked)
	}
}

// The suffix is a label boundary: use-application-dns.network is someone's site.
func TestANeighbourOfTheCanaryIsForwardedUnchanged(t *testing.T) {
	upstream := startUpstream(t, "198.51.100.7")
	server := serverOn(upstream)

	for _, name := range []string{"example.ru", "use-application-dns.network"} {
		answer := ask(server, name)
		if answer == nil {
			t.Fatalf("%s was not answered at all", name)
		}
		if answer.Rcode != dns.RcodeSuccess {
			t.Errorf("%s: rcode %d, want a plain answer", name, answer.Rcode)
		}
		if len(answer.Answer) != 1 {
			t.Fatalf("%s: answered with %d records, want 1", name, len(answer.Answer))
		}
		if address := answer.Answer[0].(*dns.A).A.String(); address != "198.51.100.7" {
			t.Errorf("%s: answered %s, want what the upstream said", name, address)
		}
	}
	if asked := upstream.names(); len(asked) != 2 {
		t.Fatalf("the upstream was asked %v, want both names", asked)
	}
}

func TestTheCanaryIsCountedLikeAnyOtherQuery(t *testing.T) {
	upstream := startUpstream(t, "198.51.100.7")
	server := serverOn(upstream)

	ask(server, "example.ru")
	ask(server, "use-application-dns.net")

	if queries := server.Activity().Queries; queries != 2 {
		t.Fatalf("counted %d queries, want both", queries)
	}
}

func TestActivityCarriesTheRoutesTheAnswersInstalled(t *testing.T) {
	upstream := startUpstream(t, "198.51.100.7")
	server := serverOn(upstream)

	ask(server, "example.com")
	if activity := server.Activity(); activity.Queries != 1 || activity.Held.Routes != 0 {
		t.Fatalf("%+v after a name no rule is about", activity)
	}

	ask(server, "example.ru")
	if activity := server.Activity(); activity.Queries != 2 || activity.Held.Routes != 1 {
		t.Fatalf("%+v after a name that goes past the tunnel", activity)
	}
}

// The statistics take the counts every second, beside answers that hold the observer.
func TestTheCountsOfNamesWaitForNoAnswer(t *testing.T) {
	server := serverOver()
	server.queries.Store(5)
	server.unanswered.Store(2)
	activity := server.Activity()
	server.observer.mutex.Lock()
	defer server.observer.mutex.Unlock()

	counted := make(chan Counts, 1)
	go func() { counted <- server.Counts() }()

	select {
	case counts := <-counted:
		if counts != (Counts{Asked: activity.Queries, Silent: activity.Failed}) {
			t.Errorf("counted %v, want those of %+v", counts, activity)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the counts waited for the observer")
	}
}

func TestListenRefusesWithoutAnUpstream(t *testing.T) {
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)

	if _, err := Listen(netip.MustParseAddr("127.0.0.1"), Upstream{}, observer, nil); err == nil {
		t.Fatal("listening with nowhere to forward to")
	}
}

func TestListenGivesBackTheOtherSocketWhenOneIsTaken(t *testing.T) {
	taken, err := net.ListenPacket("udp", "127.0.0.1:53")
	if err != nil {
		t.Skipf("port 53 of the loopback is not ours to take: %v", err)
	}
	defer taken.Close()

	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)
	upstream := Upstream{Servers: []string{"192.0.2.1"}}
	if _, err := Listen(netip.MustParseAddr("127.0.0.1"), upstream, observer, nil); err == nil {
		t.Fatal("the resolver came up on an address whose port is taken")
	}

	stream, err := net.Listen("tcp", "127.0.0.1:53")
	if err != nil {
		t.Fatalf("the TCP socket was left behind: %v", err)
	}
	_ = stream.Close()
}

func TestAListenerThatPanickedTakesTheResolverDown(t *testing.T) {
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)
	server := &Server{observer: observer, stopped: make(chan struct{})}
	started := make(chan error, 2)
	late := make(chan error, 1)

	go serveInto("a test listener", func() error { panic("something gave way") }, started)
	ended := make(chan *Server, 1)
	go server.watch("127.0.0.1:53", started, func(failed *Server, err error) {
		ended <- failed
		late <- err
	})
	defer server.Close()

	select {
	case err := <-late:
		if !strings.Contains(err.Error(), "something gave way") {
			t.Errorf("the session heard %q", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the session was not told the resolver is gone")
	}
	if !server.closing() {
		t.Error("the resolver was left standing over a dead listener")
	}
	if failed := <-ended; failed != server {
		t.Error("the session was told of another resolver")
	}
}

func TestAnyBypass(t *testing.T) {
	tunnelOnly := NameRules([]Rule{
		{Kind: KindZone, Value: "ru", Direction: DirectionTunnel},
		{Kind: KindDomain, Value: "example.com", Direction: DirectionTunnel},
	}, DirectionBypass)
	if tunnelOnly.AnyBypass() {
		t.Error("rules that all go to the tunnel claimed a bypass")
	}

	mixed := NameRules([]Rule{
		{Kind: KindZone, Value: "ru", Direction: DirectionTunnel},
		{Kind: KindDomain, Value: "bank.example", Direction: DirectionBypass},
	}, DirectionTunnel)
	if !mixed.AnyBypass() {
		t.Error("one bypass among several was not noticed")
	}

	if (Rules{}).AnyBypass() {
		t.Error("an empty policy claimed a bypass")
	}
}

func TestNameResolversKeepsOnlyWhatItCanAsk(t *testing.T) {
	rules := NameResolvers([]ResolverRule{
		{Kind: "ip", Value: "203.0.113.0/24", Resolver: netip.MustParseAddr("10.0.0.53")},
		{Kind: KindDomain, Value: "", Resolver: netip.MustParseAddr("10.0.0.53")},
		{Kind: KindZone, Value: "corp.example"},
		{Kind: KindZone, Value: "CORP.EXAMPLE.", Resolver: netip.MustParseAddr("10.0.0.53")},
	})

	if len(rules.List) != 1 {
		t.Fatalf("kept %d rules, want 1: %+v", len(rules.List), rules.List)
	}
	if rules.List[0].Value != "corp.example" {
		t.Fatalf("value %q, want canonical %q", rules.List[0].Value, "corp.example")
	}
	if addresses := rules.Addresses(); len(addresses) != 1 {
		t.Fatalf("named %d resolvers, want 1", len(addresses))
	}
}

func TestARuleForTheNetworksResolverNamesNoAddress(t *testing.T) {
	rules := NameResolvers([]ResolverRule{{Kind: KindZone, Value: "corp.example", Network: true}})

	if resolver, matched := rules.Match("git.corp.example"); !matched || resolver.IsValid() {
		t.Errorf("matched %v at %v, want a match with no address", matched, resolver)
	}
	if addresses := rules.Addresses(); len(addresses) != 0 {
		t.Errorf("named %v, want no address to keep reachable", addresses)
	}
}

func TestResolverRulesPreferTheLongerRule(t *testing.T) {
	inside := netip.MustParseAddr("10.0.0.53")
	public := netip.MustParseAddr("9.9.9.9")
	rules := NameResolvers([]ResolverRule{
		{Kind: KindZone, Value: "example", Resolver: public},
		{Kind: KindZone, Value: "corp.example", Resolver: inside},
		{Kind: KindDomain, Value: "www.corp.example", Resolver: public},
	})

	cases := []struct {
		name string
		want netip.Addr
		hit  bool
	}{
		{"corp.example", inside, true},
		{"files.corp.example.", inside, true},
		{"www.corp.example", public, true},
		{"deep.www.corp.example", inside, true},
		{"other.example", public, true},
		{"example.com", netip.Addr{}, false},
	}
	for _, item := range cases {
		got, hit := rules.Match(item.name)
		if got != item.want || hit != item.hit {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", item.name, got, hit, item.want, item.hit)
		}
	}
}

func TestOfANameAndAZoneOfOneValueTheNameAnswersForItselfInEitherOrder(t *testing.T) {
	name := ResolverRule{Kind: KindDomain, Value: "corp.example", Resolver: netip.MustParseAddr("10.0.0.53")}
	zone := ResolverRule{Kind: KindZone, Value: "corp.example", Resolver: netip.MustParseAddr("9.9.9.9")}
	for _, written := range [][]ResolverRule{{name, zone}, {zone, name}} {
		rules := NameResolvers(written)

		if got, _ := rules.Match("Corp.Example."); got != name.Resolver {
			t.Errorf("a %s before a %s: the name is asked at %v, want its own %v", written[0].Kind, written[1].Kind, got, name.Resolver)
		}
		if got, _ := rules.Match("files.corp.example"); got != zone.Resolver {
			t.Errorf("a %s before a %s: a name under it is asked at %v, want the zone's %v", written[0].Kind, written[1].Kind, got, zone.Resolver)
		}
	}
}

func TestOfTwoZonesOfOneValueTheResolverWrittenFirstAnswers(t *testing.T) {
	first, second := netip.MustParseAddr("10.0.0.53"), netip.MustParseAddr("9.9.9.9")
	rules := NameResolvers([]ResolverRule{
		{Kind: KindZone, Value: "corp.example", Resolver: first},
		{Kind: KindZone, Value: "corp.example", Resolver: second},
	})

	if got, _ := rules.Match("corp.example"); got != first {
		t.Errorf("asked at %v, want %v", got, first)
	}
}

func TestAResolverRuleForANameDoesNotCoverItsSubdomains(t *testing.T) {
	rules := NameResolvers([]ResolverRule{
		{Kind: KindDomain, Value: "corp.example", Resolver: netip.MustParseAddr("10.0.0.53")},
	})

	if _, hit := rules.Match("files.corp.example"); hit {
		t.Error("a rule about one name answered for a name under it")
	}
	if _, hit := rules.Match("corp.example"); !hit {
		t.Error("a rule about one name did not answer for that name")
	}
}

// Which upstream answered, told apart by what each one says.
const (
	insideTheTunnel = "198.51.100.7"
	onTheNetwork    = "203.0.113.7"
)

// serverBetween builds a resolver with the config's servers and the network's
// resolver, unpinned: which interface a socket leaves by is checked by hand.
func serverBetween(t *testing.T, rules Rules, upstream Upstream) *Server {
	t.Helper()
	inside := startUpstream(t, insideTheTunnel)
	network := startUpstream(t, onTheNetwork)

	return &Server{
		observer: NewObserver(rules, newFakeRouter(), nil, nil),
		upstream: upstream,
		servers:  routedNormally(withPort([]string{inside.address})),
		client:   &dns.Client{Timeout: time.Second},
		local:    []upstreamAddress{{address: network.address, local: true}},
		stopped:  make(chan struct{}),
	}
}

func answerFor(t *testing.T, server *Server, name string) string {
	t.Helper()
	answer := ask(server, name)
	if answer == nil || answer.Rcode != dns.RcodeSuccess || len(answer.Answer) == 0 {
		t.Fatalf("%s was not answered: %v", name, answer)
	}
	return answer.Answer[0].(*dns.A).A.String()
}

func TestANameLeavingPastTheTunnelIsAskedOnTheNetwork(t *testing.T) {
	server := serverBetween(t,
		zoneRules(DirectionBypass, DirectionTunnel),
		Upstream{Local: true},
	)

	if got := answerFor(t, server, "www.example.ru"); got != onTheNetwork {
		t.Errorf("a bypassed name was answered %s, want the resolver of the network", got)
	}
	if got := answerFor(t, server, "www.example.com"); got != insideTheTunnel {
		t.Errorf("a tunnelled name was answered %s, want the servers of the config", got)
	}
}

func TestWithTheSwitchOffEveryNameIsAskedInsideTheTunnel(t *testing.T) {
	server := serverBetween(t,
		zoneRules(DirectionBypass, DirectionTunnel),
		Upstream{Local: false},
	)

	if got := answerFor(t, server, "www.example.ru"); got != insideTheTunnel {
		t.Errorf("answered %s with the switch off, want the servers of the config", got)
	}
}

func TestWithTheDefaultPastTheTunnelAnUnmatchedNameIsAskedOnTheNetwork(t *testing.T) {
	server := serverBetween(t,
		NameRules([]Rule{
			{Kind: KindZone, Value: "bank.example", Direction: DirectionTunnel},
		}, DirectionBypass),
		Upstream{Local: true},
	)

	if got := answerFor(t, server, "www.example.com"); got != onTheNetwork {
		t.Errorf("an unmatched name was answered %s, want the resolver of the network", got)
	}
	if got := answerFor(t, server, "files.bank.example"); got != insideTheTunnel {
		t.Errorf("a tunnelled name was answered %s, want the servers of the config", got)
	}
}

func TestAZoneARuleSendsToTheNetworkIsAskedThereWhateverItsDirection(t *testing.T) {
	server := serverBetween(t,
		NameRules(nil, DirectionTunnel),
		Upstream{Rules: NameResolvers([]ResolverRule{{Kind: KindZone, Value: "corp.example", Network: true}})},
	)

	if got := answerFor(t, server, "git.corp.example"); got != onTheNetwork {
		t.Errorf("answered %s, want the resolver of the network", got)
	}
	if got := answerFor(t, server, "www.example.com"); got != insideTheTunnel {
		t.Errorf("another name was answered %s, want the servers of the config", got)
	}

	server.SetLocal(nil, nil)
	if answer := ask(server, "git.corp.example"); answer == nil || answer.Rcode != dns.RcodeServerFailure {
		t.Errorf("answered %v on a network without a resolver, want a server failure", answer)
	}
}

func TestUnderATunnelOfIPv4AloneANameRuledIntoItGetsNoIPv6Address(t *testing.T) {
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "inside.example", Direction: DirectionTunnel},
		{Kind: KindZone, Value: "past.example", Direction: DirectionBypass},
	}, DirectionTunnel)

	for _, test := range []struct {
		name     string
		onlyIPv4 bool
		asked    bool
	}{
		{"www.inside.example", true, false},
		{"www.inside.example", false, true},
		{"www.past.example", true, true},
		{"www.example.com", true, true},
	} {
		upstream := startUpstream(t, insideTheTunnel)
		server := serverOn(upstream)
		server.observer = NewObserver(rules, newFakeRouter(), nil, nil)
		server.upstream = Upstream{OnlyIPv4: test.onlyIPv4}

		request := new(dns.Msg)
		request.SetQuestion(dns.Fqdn(test.name), dns.TypeAAAA)
		writer := &recordingWriter{}
		server.handle(writer, request)

		if answer := writer.written; answer == nil || answer.Rcode != dns.RcodeSuccess {
			t.Errorf("%s: answered %v, want a success", test.name, answer)
		}
		if asked := len(upstream.names()) > 0; asked != test.asked {
			t.Errorf("%s, IPv4 alone %v: asked upstream %v, want %v", test.name, test.onlyIPv4, asked, test.asked)
		}
	}
}

func TestARecordGivesNoIPv6AddressToANameRuledIntoATunnelOfIPv4Alone(t *testing.T) {
	for _, test := range []struct {
		direction Direction
		onlyIPv4  bool
		kind      uint16
		want      string
	}{
		{DirectionTunnel, true, dns.TypeA, "192.0.2.40"},
		{DirectionTunnel, true, dns.TypeAAAA, ""},
		{DirectionTunnel, false, dns.TypeAAAA, "2001:db8::40"},
		{DirectionBypass, true, dns.TypeAAAA, "2001:db8::40"},
	} {
		upstream := startUpstream(t, insideTheTunnel)
		server := serverOn(upstream)
		server.observer = NewObserver(zoneRules(test.direction, DirectionBypass), newFakeRouter(), nil, nil)
		server.upstream = Upstream{OnlyIPv4: test.onlyIPv4, Records: dnsrecord.New([]dnsrecord.Record{
			{Name: "stand.example.ru", IPv4: "192.0.2.40", IPv6: "2001:db8::40"},
		})}

		answer := askType(server, "stand.example.ru", test.kind)
		if answer == nil || answer.Rcode != dns.RcodeSuccess {
			t.Fatalf("%s: answered %v, want a success", dns.TypeToString[test.kind], answer)
		}
		got := ""
		if len(answer.Answer) > 0 {
			address, _ := addressOf(answer.Answer[0])
			got = address.String()
		}
		if got != test.want {
			t.Errorf("%s %s, IPv4 alone %v: answered %q, want %q",
				test.direction, dns.TypeToString[test.kind], test.onlyIPv4, got, test.want)
		}
		if asked := upstream.names(); len(asked) != 0 {
			t.Errorf("a recorded name was asked upstream: %v", asked)
		}
	}
}

func TestAnHTTPSQuestionAboutAPortFollowsTheRulesOfItsSite(t *testing.T) {
	address := startHTTPSUpstream(t, httpsAnswer("example.ru.", ".", 1, "198.51.100.7", "2001:db8::7"))
	router := newFakeRouter()
	rules := NameRules([]Rule{{Kind: KindDomain, Value: "api.example.ru", Direction: DirectionTunnel}}, DirectionBypass)
	server := &Server{
		observer: NewObserver(rules, router, nil, nil),
		servers:  routedNormally(withPort([]string{address})),
		client:   &dns.Client{Timeout: time.Second},
		stopped:  make(chan struct{}),
		upstream: Upstream{OnlyIPv4: true},
	}
	const asked = "_8443._https.api.example.ru"

	answer := askType(server, asked, dns.TypeHTTPS)

	if answer == nil || len(answer.Answer) != 1 || answer.Question[0].Name != dns.Fqdn(asked) {
		t.Fatalf("answered %v", answer)
	}
	hints := hintsOf(answer.Answer[0].(*dns.HTTPS))
	if want := []netip.Addr{netip.MustParseAddr("198.51.100.7")}; !slices.Equal(hints, want) {
		t.Errorf("hinted at %v, want %v", hints, want)
	}
	if want := map[netip.Prefix]Direction{netip.MustParsePrefix("198.51.100.7/32"): DirectionTunnel}; !maps.Equal(router.added, want) {
		t.Errorf("routed %v, want %v", router.added, want)
	}
}

func TestWithNoResolverOnTheNetworkNamesAreAskedInsideTheTunnel(t *testing.T) {
	server := serverBetween(t,
		zoneRules(DirectionBypass, DirectionTunnel),
		Upstream{Local: true},
	)
	server.SetLocal(nil, nil)

	if got := answerFor(t, server, "www.example.ru"); got != insideTheTunnel {
		t.Errorf("answered %s with no resolver on the network, want the config", got)
	}
}

func TestAResolverOnTheNetworkThatDoesNotAnswerIsNotRetriedInsideTheTunnel(t *testing.T) {
	inside := startUpstream(t, insideTheTunnel)
	server := &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		upstream: Upstream{Local: true},
		servers:  routedNormally(withPort([]string{inside.address})),
		client:   &dns.Client{Timeout: 50 * time.Millisecond},
		// Reserved for documentation, so nothing is listening and nothing will.
		local:   []upstreamAddress{{address: "192.0.2.1:53", local: true}},
		stopped: make(chan struct{}),
	}

	answer := ask(server, "www.example.ru")

	if answer == nil || answer.Rcode != dns.RcodeServerFailure {
		t.Fatalf("answered %v, want a server failure", answer)
	}
	if asked := inside.names(); len(asked) != 0 {
		t.Fatalf("the servers of the config were asked after all: %v", asked)
	}
}

// lanZones owns the local zones of 192.168.0.0/16, with 192.0.2.0/24 standing
// for a local network where nothing listens.
func lanZones() *localnet.Zones {
	return localnet.NewZones([]netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("192.0.2.0/24"),
	}, nil)
}

func TestALocalNameIsAskedOnTheNetworkWhateverItsDirection(t *testing.T) {
	server := serverBetween(t,
		NameRules([]Rule{{Kind: KindZone, Value: "lan", Direction: DirectionTunnel}}, DirectionTunnel),
		Upstream{Zones: lanZones()},
	)

	if got := answerFor(t, server, "nas.lan"); got != onTheNetwork {
		t.Errorf("a local name was answered %s, want the resolver of the network", got)
	}
	if got := answerFor(t, server, "www.example.com"); got != insideTheTunnel {
		t.Errorf("another name was answered %s, want the servers of the config", got)
	}
}

func TestALocalNameOnANetworkWithoutAResolverIsAskedNowhere(t *testing.T) {
	inside := startUpstream(t, insideTheTunnel)
	server := &Server{
		observer: NewObserver(Rules{}, newFakeRouter(), nil, nil),
		upstream: Upstream{Zones: lanZones()},
		servers:  routedNormally(withPort([]string{inside.address})),
		client:   &dns.Client{Timeout: time.Second},
		stopped:  make(chan struct{}),
	}

	answer := ask(server, "5.1.168.192.in-addr.arpa")

	if answer == nil || answer.Rcode != dns.RcodeNameError {
		t.Fatalf("answered %v, want NXDOMAIN", answer)
	}
	if asked := inside.names(); len(asked) != 0 {
		t.Fatalf("the servers of the config were asked: %v", asked)
	}
}

func TestALocalResolverThatDoesNotAnswerIsNotRetriedInsideTheTunnel(t *testing.T) {
	inside := startUpstream(t, insideTheTunnel)
	server := &Server{
		observer: NewObserver(Rules{}, newFakeRouter(), nil, nil),
		upstream: Upstream{Zones: lanZones()},
		servers:  routedNormally(withPort([]string{inside.address})),
		client:   &dns.Client{Timeout: 50 * time.Millisecond},
		// Reserved for documentation, so nothing is listening and nothing will.
		local:   []upstreamAddress{{address: "192.0.2.1:53", local: true}},
		stopped: make(chan struct{}),
	}

	answer := ask(server, "nas.lan")

	if answer == nil || answer.Rcode != dns.RcodeServerFailure {
		t.Fatalf("answered %v, want a server failure", answer)
	}
	if asked := inside.names(); len(asked) != 0 {
		t.Fatalf("the servers of the config were asked after all: %v", asked)
	}
}

func TestALocalNameIsNotAskedAtAPublicResolverTheNetworkHandsOut(t *testing.T) {
	inside := startUpstream(t, insideTheTunnel)
	server := &Server{
		observer: NewObserver(Rules{}, newFakeRouter(), nil, nil),
		upstream: Upstream{Zones: lanZones(), Local: true},
		servers:  routedNormally(withPort([]string{inside.address})),
		client:   &dns.Client{Timeout: 50 * time.Millisecond},
		// Public and silent: asking it would end in a server failure.
		local:   []upstreamAddress{{address: "198.51.100.1:53", local: true}},
		stopped: make(chan struct{}),
	}

	answer := ask(server, "nas.lan")

	if answer == nil || answer.Rcode != dns.RcodeNameError {
		t.Fatalf("answered %v, want NXDOMAIN without asking", answer)
	}
	if asked := inside.names(); len(asked) != 0 {
		t.Fatalf("the servers of the config were asked: %v", asked)
	}
}

func TestAResolverRuleOutranksALocalZone(t *testing.T) {
	named := netip.MustParseAddr("192.168.1.53")
	server := serverBetween(t, Rules{}, Upstream{
		Zones: lanZones(),
		Rules: NameResolvers([]ResolverRule{{Kind: KindZone, Value: "office.lan", Resolver: named}}),
	})

	if choice, address := server.ResolverOf("files.office.lan"); choice != ResolverNamed || address != named {
		t.Errorf("files.office.lan goes to %s %v, want the named resolver", choice, address)
	}
	if choice, _ := server.ResolverOf("nas.lan"); choice != ResolverNetwork {
		t.Errorf("nas.lan goes to %s, want the network", choice)
	}
}

func TestTheReverseZoneOfAnAddressTheTunnelTakesOnLeavesTheNetwork(t *testing.T) {
	server := serverBetween(t, Rules{}, Upstream{Zones: lanZones()})
	pointer := "5.1.168.192.in-addr.arpa"
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("192.0.2.0/24")}

	server.SetZones(localnet.NewZones(lan, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}))
	if choice, _ := server.ResolverOf(pointer); choice != ResolverTunnel {
		t.Errorf("%s goes to %s once the tunnel holds it, want the tunnel", pointer, choice)
	}

	server.SetZones(lanZones())
	if choice, _ := server.ResolverOf(pointer); choice != ResolverNetwork {
		t.Errorf("%s goes to %s once the tunnel lets it go, want the network", pointer, choice)
	}
}

func TestALateAnswerOfTheNetworkForAZoneTakenFromItIsAskedAgain(t *testing.T) {
	inside := startUpstream(t, insideTheTunnel)
	network := startUpstream(t, onTheNetwork)
	server := &Server{
		observer: NewObserver(Rules{}, newFakeRouter(), nil, nil),
		upstream: Upstream{Zones: lanZones(), Local: true},
		servers:  routedNormally(withPort([]string{inside.address})),
		client:   &dns.Client{Timeout: time.Second},
		local:    []upstreamAddress{systemProxy(network)},
		stopped:  make(chan struct{}),
	}
	pointer := "5.1.168.192.in-addr.arpa"
	release := network.hold()

	answered := make(chan *dns.Msg, 1)
	go func() { answered <- ask(server, pointer) }()
	for deadline := time.Now().Add(time.Second); len(network.names()) == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the resolver of the network was never asked")
		}
		time.Sleep(time.Millisecond)
	}
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("192.0.2.0/24")}
	server.SetZones(localnet.NewZones(lan, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}))
	close(release)

	answer := <-answered
	if answer == nil || len(answer.Answer) == 0 {
		t.Fatalf("the name was not answered: %v", answer)
	}
	if got := answer.Answer[0].(*dns.A).A.String(); got != insideTheTunnel {
		t.Errorf("answered %s once the tunnel took the zone, want the servers of the config", got)
	}
}

func TestANamedResolverThatDoesNotAnswerIsNotRetriedElsewhere(t *testing.T) {
	inside := startUpstream(t, insideTheTunnel)
	server := &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		upstream: Upstream{Rules: NameResolvers([]ResolverRule{{
			Kind: KindZone, Value: "corp.example",
			Resolver: netip.MustParseAddr("192.0.2.1"),
		}})},
		servers: routedNormally(withPort([]string{inside.address})),
		client:  &dns.Client{Timeout: 50 * time.Millisecond},
		stopped: make(chan struct{}),
	}

	answer := ask(server, "files.corp.example")

	if answer == nil || answer.Rcode != dns.RcodeServerFailure {
		t.Fatalf("answered %v, want a server failure", answer)
	}
	if asked := inside.names(); len(asked) != 0 {
		t.Fatalf("the servers of the config were asked after all: %v", asked)
	}
}

func TestTheUpstreamChosenForAName(t *testing.T) {
	inside := netip.MustParseAddr("10.0.0.53")
	onMachine := netip.MustParseAddr("127.0.0.53")
	server := &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		upstream: Upstream{
			Local: true,
			Rules: NameResolvers([]ResolverRule{
				{Kind: KindZone, Value: "corp.example.ru", Resolver: inside},
				{Kind: KindZone, Value: "corp.example.com", Resolver: inside},
				{Kind: KindZone, Value: "home.example.ru", Resolver: onMachine},
			}),
		},
		servers: routedNormally([]string{"1.1.1.1:53"}),
	}
	network := []upstreamAddress{{address: "192.168.0.1:53", local: true}}

	cases := map[string]upstreamAddress{
		// A rule wins, the direction still picks the way out.
		"files.corp.example.ru":  {address: "10.0.0.53:53", local: true},
		"files.corp.example.com": {address: "10.0.0.53:53", local: false},
		// A resolver on this machine is never pinned.
		"files.home.example.ru": {address: "127.0.0.53:53", local: true, loopback: true},
		// No rule: the network for a bypassed name, the config for the rest.
		"www.example.ru":  network[0],
		"www.example.com": {address: "1.1.1.1:53", local: false},
	}
	for name, want := range cases {
		chosen := server.upstreamFor(name, network)
		if len(chosen) != 1 || chosen[0] != want {
			t.Errorf("%s went to %+v, want %+v", name, chosen, want)
		}
	}
}

func TestOnlyAResolverBeyondThisMachineIsPinned(t *testing.T) {
	upstream := startUpstream(t, onTheNetwork)
	server := serverOn(upstream)
	server.upstream.Local = true
	refusing := func(string, string, syscall.RawConn) error { return errors.New("pinned") }

	for _, entry := range []struct {
		resolver upstreamAddress
		want     int
	}{
		{systemProxy(upstream), dns.RcodeSuccess},
		{upstreamAddress{address: upstream.address, local: true}, dns.RcodeServerFailure},
	} {
		server.SetLocal(refusing, nil)
		server.local = []upstreamAddress{entry.resolver}

		if answer := ask(server, "www.example.ru"); answer == nil || answer.Rcode != entry.want {
			t.Errorf("%+v answered %v, want %s", entry.resolver, answer, dns.RcodeToString[entry.want])
		}
	}
}

func TestTheResolverOfANameIsNamedWithoutAsking(t *testing.T) {
	inside := netip.MustParseAddr("10.0.0.53")
	server := &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		upstream: Upstream{
			Local: true,
			Rules: NameResolvers([]ResolverRule{
				{Kind: KindZone, Value: "corp.example.com", Resolver: inside},
			}),
		},
		servers: routedNormally([]string{"1.1.1.1:53"}),
		local:   []upstreamAddress{{address: "192.168.0.1:53", local: true}},
	}

	cases := map[string]struct {
		choice  ResolverChoice
		address netip.Addr
	}{
		"files.corp.example.com": {ResolverNamed, inside},
		"www.example.ru":         {ResolverNetwork, netip.MustParseAddr("192.168.0.1")},
		"www.example.com":        {ResolverTunnel, netip.Addr{}},
	}
	for name, want := range cases {
		choice, address := server.ResolverOf(name)
		if choice != want.choice || address != want.address {
			t.Errorf("%s: (%s, %v), want (%s, %v)", name, choice, address, want.choice, want.address)
		}
	}
}

func TestAMatchNamesTheRuleThatAnswered(t *testing.T) {
	rules := patternRules()

	cases := map[string]Rule{
		"rr1.googlevideo.com": {Kind: KindDomain, Value: "rr1.googlevideo.com", Direction: DirectionTunnel},
		"x.ads.example.ru":    {Kind: KindZone, Value: "ads.example.ru", Direction: DirectionBypass},
		"r5.googlevideo.com":  {Kind: KindRegex, Value: `^.+\.googlevideo\.com$`, Direction: DirectionBypass},
	}
	for name, want := range cases {
		if got, found := rules.MatchRule(name); !found || got != want {
			t.Errorf("%s: %+v (found %v), want %+v", name, got, found, want)
		}
	}
	if _, found := rules.MatchRule("example.com"); found {
		t.Error("a name no rule is about was matched")
	}
}

func patternRules() Rules {
	return NameRules([]Rule{
		{Kind: KindRegex, Value: `^.+\.googlevideo\.com$`, Direction: DirectionBypass},
		{Kind: KindRegex, Value: "(", Direction: DirectionBypass},
		{Kind: KindDomain, Value: "rr1.googlevideo.com", Direction: DirectionTunnel},
		{Kind: KindZone, Value: "ads.example.ru", Direction: DirectionBypass},
		{Kind: KindDomain, Value: "ads.example.ru", Direction: DirectionTunnel},
	}, DirectionTunnel)
}

func TestAPatternMatchesTheWholeName(t *testing.T) {
	rules := patternRules()

	cases := []struct {
		name string
		want Direction
		hit  bool
	}{
		{"r5---sn-4g5e6nzs.googlevideo.com", DirectionBypass, true},
		{"RR2.GoogleVideo.Com.", DirectionBypass, true},
		{"googlevideo.com", DirectionTunnel, false},
	}
	for _, item := range cases {
		got, hit := rules.Match(item.name)
		if got != item.want || hit != item.hit {
			t.Errorf("%s: got (%s, %v), want (%s, %v)", item.name, got, hit, item.want, item.hit)
		}
	}
}

func TestANameBeatsAPattern(t *testing.T) {
	if got, hit := patternRules().Match("rr1.googlevideo.com"); !hit || got != DirectionTunnel {
		t.Errorf("the name rule lost to the pattern: got (%s, %v)", got, hit)
	}
}

func TestANameBeatsTheZoneOfTheSameValue(t *testing.T) {
	rules := patternRules()

	if got, _ := rules.Match("ads.example.ru"); got != DirectionTunnel {
		t.Errorf("ads.example.ru = %s, want the name rule", got)
	}
	if got, _ := rules.Match("img.ads.example.ru"); got != DirectionBypass {
		t.Errorf("img.ads.example.ru = %s, want the zone rule", got)
	}
}

func TestAPatternCountsAsABypass(t *testing.T) {
	if !patternRules().AnyBypass() {
		t.Error("a pattern pointing past the tunnel did not claim a bypass")
	}
}

func TestAPatternRE2RefusesIsDropped(t *testing.T) {
	for _, rule := range patternRules().List {
		if rule.Kind == KindRegex && rule.Value == "(" {
			t.Fatal("an uncompilable pattern was kept")
		}
	}
}

// listRule is a list rule holding [names] and [zones], valued by the digest of its file.
func listRule(t *testing.T, names, zones []string, direction Direction) Rule {
	t.Helper()
	data := rulelist.Encode(names, zones)
	set, err := rulelist.Parse(data)
	if err != nil {
		t.Fatalf("parse the list: %v", err)
	}
	return Rule{Kind: KindList, Value: rulelist.Digest(data), Direction: direction, Set: set}
}

func TestAListRuleDecidesItsNamesAndTheNamesUnderItsZones(t *testing.T) {
	list := listRule(t, []string{"video.example"}, []string{"cdn.example"}, DirectionTunnel)
	rules := NameRules([]Rule{list}, DirectionBypass)

	for _, name := range []string{"video.example", "cdn.example", "IMG.cdn.example."} {
		if got, found := rules.MatchRule(name); !found || got != list {
			t.Errorf("%s: %+v (found %v), want the list rule", name, got, found)
		}
	}
	for _, name := range []string{"www.video.example", "example"} {
		if direction, hit := rules.Match(name); hit {
			t.Errorf("%s matched with %s", name, direction)
		}
	}
	if rules.Empty() || !rules.AnyTunnel() || rules.AnyBypass() || rules.AnyRefusal() {
		t.Errorf("empty %v, tunnel %v, bypass %v, refusal %v",
			rules.Empty(), rules.AnyTunnel(), rules.AnyBypass(), rules.AnyRefusal())
	}
}

func TestARuleWrittenByHandBeatsAListAtAnEqualValue(t *testing.T) {
	rules := NameRules([]Rule{
		listRule(t, []string{"video.example"}, []string{"cdn.example"}, DirectionTunnel),
		{Kind: KindDomain, Value: "video.example", Direction: DirectionBlock},
		{Kind: KindZone, Value: "cdn.example", Direction: DirectionBypass},
		{Kind: KindZone, Value: "example", Direction: DirectionBypass},
	}, DirectionBypass)

	cases := []struct {
		name string
		want Direction
	}{
		{"video.example", DirectionBlock},
		{"img.cdn.example", DirectionBypass},
	}
	for _, item := range cases {
		if got, _ := rules.Match(item.name); got != item.want {
			t.Errorf("%s = %s, want %s", item.name, got, item.want)
		}
	}
	if got, _ := NameRules([]Rule{
		{Kind: KindZone, Value: "example", Direction: DirectionBypass},
		listRule(t, nil, []string{"cdn.example"}, DirectionTunnel),
	}, DirectionBypass).Match("img.cdn.example"); got != DirectionTunnel {
		t.Errorf("a deeper list zone lost to a wider hand zone: %s", got)
	}
}

func TestOfTwoListsTheOneWrittenFirstWins(t *testing.T) {
	rules := NameRules([]Rule{
		listRule(t, nil, []string{"cdn.example"}, DirectionBlock),
		listRule(t, []string{"img.cdn.example"}, []string{"cdn.example"}, DirectionTunnel),
	}, DirectionBypass)

	if got, _ := rules.Match("www.cdn.example"); got != DirectionBlock {
		t.Errorf("an equal zone = %s, want the first list", got)
	}
	if got, _ := rules.Match("img.cdn.example"); got != DirectionTunnel {
		t.Errorf("a name in the second list = %s, want it over the first list's zone", got)
	}
}

func TestAListRuleWithoutItsSetOrHeldIsNotKept(t *testing.T) {
	unread := listRule(t, []string{"video.example"}, nil, DirectionTunnel)
	unread.Set = nil
	held := listRule(t, []string{"video.example"}, nil, DirectionBlock)
	held.When = quicFlows

	rules := NameRules([]Rule{unread, held}, DirectionBypass)
	if !rules.Empty() || rules.AnyHeld() {
		t.Errorf("kept %v, want nothing", rules.List)
	}
}

func TestANameAListRefusesIsFilteredAndNotRouted(t *testing.T) {
	router := newFakeRouter()
	blocker := &fakeBlocker{}
	rules := NameRules([]Rule{listRule(t, nil, []string{"ads.example"}, DirectionBlock)}, DirectionBypass)
	observer := NewObserver(rules, router, nil, blocker)

	observer.Observe([]Answer{{Name: "x.ads.example", Address: netip.MustParseAddr("198.51.100.9"), TTL: time.Minute}})

	if len(router.added) != 0 {
		t.Errorf("a refused name laid routes %v", router.added)
	}
	if !slices.Contains(blocker.refused, netip.MustParsePrefix("198.51.100.9/32")) {
		t.Errorf("refused = %v, want the answer's address", blocker.refused)
	}
}

// The subset the client accepts must compile here, or a rule would show and
// never fire.
func TestTheSharedSubsetCompiles(t *testing.T) {
	for _, expression := range []string{
		`^.+\.googlevideo\.com$`,
		`.*\.(cdn|static)\.example\.(com|net)$`,
		`^ads?[0-9]{1,3}\.`,
		`(?:www\.)?example\.com`,
		`[a-z0-9-]+\.example\.(?:co\.uk|com)`,
		`\bexample\b`,
		`^[^.]+\.example\.com$`,
	} {
		var index nameindex.Index[int]
		if !index.AddPattern(expression, 0, 0) {
			t.Errorf("%s did not compile", expression)
		}
	}
}

// The walk is over the labels of the name, not over the list.
func BenchmarkMatchAgainstALargeList(b *testing.B) {
	list := make([]Rule, 0, 10000)
	for index := range 10000 {
		list = append(list, Rule{
			Kind:      KindZone,
			Value:     fmt.Sprintf("site%d.example", index),
			Direction: DirectionBypass,
		})
	}
	rules := NameRules(list, DirectionTunnel)

	b.ResetTimer()
	for b.Loop() {
		rules.Match("www.site9999.example")
	}
}

// streamWriter is a query that arrived over TCP.
type streamWriter struct {
	recordingWriter
}

func (w *streamWriter) RemoteAddr() net.Addr { return &net.TCPAddr{} }

// startStreamUpstream answers over TCP alone.
func startStreamUpstream(t *testing.T, answer string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port to listen on: %v", err)
	}
	server := &dns.Server{
		Listener: listener,
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			response := new(dns.Msg)
			response.SetReply(request)
			response.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{
					Name:   request.Question[0].Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    60,
				},
				A: net.ParseIP(answer),
			}}
			_ = writer.WriteMsg(response)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return listener.Addr().String()
}

func TestAQueryThatArrivedOverAStreamIsForwardedOverOne(t *testing.T) {
	address := startStreamUpstream(t, "198.51.100.9")
	newServer := func() *Server {
		return &Server{
			observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
			servers:  routedNormally(withPort([]string{address})),
			client:   &dns.Client{Timeout: time.Second},
			stopped:  make(chan struct{}),
		}
	}

	request := new(dns.Msg)
	request.SetQuestion("example.ru.", dns.TypeA)
	stream := &streamWriter{}
	newServer().handle(stream, request)

	if stream.written == nil {
		t.Fatal("nothing was answered at all")
	}
	if stream.written.Rcode != dns.RcodeSuccess || len(stream.written.Answer) == 0 {
		t.Fatalf("the stream query was answered %v, want the address", stream.written)
	}

	// Over a datagram the same upstream answers nothing, so the query above went over TCP.
	datagram := &recordingWriter{}
	newServer().handle(datagram, request)
	if datagram.written != nil && datagram.written.Rcode == dns.RcodeSuccess {
		t.Error("a datagram query reached an upstream that only listens on TCP")
	}
}

func TestAnAnswerWhoseRouteDidNotGoInIsMissingUntilARetryPutsItIn(t *testing.T) {
	router := newFakeRouter()
	router.failOn = netip.MustParsePrefix("198.51.100.7/32")
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	var told []bool
	observer.Watch(func(missing bool) { told = append(told, missing) })
	answer := []Answer{{Name: "www.example.ru", Address: netip.MustParseAddr("198.51.100.7")}}

	observer.Observe(answer)
	if missing := observer.Missing(); missing.Now != 1 || missing.Total != 1 {
		t.Fatalf("missing %+v after a refused route, want one now and one in all", missing)
	}

	router.failOn = netip.Prefix{}
	observer.Observe(answer)

	if missing := observer.Missing(); missing.Now != 0 || missing.Total != 1 {
		t.Errorf("missing %+v after the retry, want none now and one in all", missing)
	}
	if !slices.Equal(told, []bool{true, false}) {
		t.Errorf("told %v, want the miss and its recovery", told)
	}
}

func TestAMissingRouteIsForgottenWithItsLifetime(t *testing.T) {
	router := newFakeRouter()
	router.failOn = netip.MustParsePrefix("198.51.100.7/32")
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	now := time.Unix(1_700_000_000, 0)
	observer.now = func() time.Time { return now }
	var told []bool
	observer.Watch(func(missing bool) { told = append(told, missing) })
	observer.Observe([]Answer{{Name: "www.example.ru", Address: netip.MustParseAddr("198.51.100.7")}})

	now = now.Add(dnswire.MaximumLifetime + time.Second)
	observer.Expire()

	if missing := observer.Missing(); missing.Now != 0 {
		t.Errorf("missing %+v after the answer's lifetime, want none now", missing)
	}
	if !slices.Equal(told, []bool{true, false}) {
		t.Errorf("told %v, want the miss and its end", told)
	}
}

// The move to another network takes the missing routes back with the rest, so
// the session no longer reads degraded by the network it left.
func TestAMoveToAnotherNetworkEndsTheMissingRoutesOfTheOneLeft(t *testing.T) {
	router := newFakeRouter()
	router.failOn = netip.MustParsePrefix("198.51.100.7/32")
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	var told []bool
	observer.Watch(func(missing bool) { told = append(told, missing) })
	server := &Server{observer: observer, stopped: make(chan struct{})}
	observer.Observe([]Answer{{Name: "www.example.ru", Address: netip.MustParseAddr("198.51.100.7")}})

	server.MoveTo(nil, nil)
	observer.Observe([]Answer{{Name: "www.example.ru", Address: netip.MustParseAddr("198.51.100.8")}})

	if missing := observer.Missing(); missing.Now != 0 {
		t.Errorf("missing %+v on the new network, want none now", missing)
	}
	if !slices.Equal(told, []bool{true, false}) {
		t.Errorf("told %v, want the miss and its end with the move", told)
	}
}

func TestARefusalThatDidNotGoInIsMissing(t *testing.T) {
	blocker := &fakeBlocker{err: errors.New("BFE said no")}
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "ads.example", Direction: DirectionBlock},
	}, DirectionBypass)
	observer := NewObserver(rules, newFakeRouter(), nil, blocker)

	observer.Observe([]Answer{{Name: "tracker.ads.example", Address: netip.MustParseAddr("198.51.100.7")}})

	if missing := observer.Missing(); missing.Now != 1 {
		t.Errorf("missing %+v after a refusal that did not go in, want one", missing)
	}
}

// startCodedUpstream answers everything with [code] and no record, counting the
// questions.
func startCodedUpstream(t *testing.T, code int) (string, *atomic.Int64) {
	t.Helper()
	connection, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port to listen on: %v", err)
	}
	var asked atomic.Int64
	server := &dns.Server{
		PacketConn: connection,
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			asked.Add(1)
			response := new(dns.Msg)
			response.SetRcode(request, code)
			_ = writer.WriteMsg(response)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return connection.LocalAddr().String(), &asked
}

func serverOver(addresses ...string) *Server {
	return &Server{
		observer: NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil),
		servers:  routedNormally(addresses),
		client:   &dns.Client{Timeout: time.Second},
		stopped:  make(chan struct{}),
	}
}

func TestAFailingOrRefusingFirstServerGivesTheNextItsTurn(t *testing.T) {
	for _, code := range []int{dns.RcodeServerFailure, dns.RcodeRefused} {
		t.Run(dns.RcodeToString[code], func(t *testing.T) {
			failing, _ := startCodedUpstream(t, code)
			answering := startUpstream(t, insideTheTunnel)
			server := serverOver(failing, answering.address)

			if got := answerFor(t, server, "www.example.com"); got != insideTheTunnel {
				t.Errorf("answered %s, want the second server's address", got)
			}
		})
	}
}

func TestEveryServerRefusingIsAnsweredWithTheRefusal(t *testing.T) {
	first, _ := startCodedUpstream(t, dns.RcodeRefused)
	second, _ := startCodedUpstream(t, dns.RcodeRefused)
	server := serverOver(first, second)

	if answer := ask(server, "www.example.com"); answer == nil || answer.Rcode != dns.RcodeRefused {
		t.Fatalf("answered %v, want the refusal as it came", answer)
	}
}

// A refusal passed on is no answer: counted as one, a resolver refusing
// everything would leave nothing unanswered in the log.
func TestOnlyWhatEveryServerDeclinedIsCountedAndByItsCode(t *testing.T) {
	for _, session := range []struct {
		name   string
		first  int
		second int
		want   Counts
	}{
		{"every server refused", dns.RcodeRefused, dns.RcodeRefused, Counts{Asked: 1, Refusals: 1}},
		{"every server failed", dns.RcodeServerFailure, dns.RcodeServerFailure, Counts{Asked: 1, ServerFailures: 1}},
		{"the second answered", dns.RcodeRefused, dns.RcodeSuccess, Counts{Asked: 1}},
		{"the name does not exist", dns.RcodeNameError, dns.RcodeSuccess, Counts{Asked: 1}},
		{"an empty answer", dns.RcodeSuccess, dns.RcodeSuccess, Counts{Asked: 1}},
	} {
		t.Run(session.name, func(t *testing.T) {
			first, _ := startCodedUpstream(t, session.first)
			second, _ := startCodedUpstream(t, session.second)
			server := serverOver(first, second)

			if answer := ask(server, "www.example.com"); answer == nil {
				t.Fatal("nothing was answered")
			}
			if counts := server.Counts(); counts != session.want {
				t.Errorf("counted %+v, want %+v", counts, session.want)
			}
		})
	}
}

func TestANameThatDoesNotExistEndsTheQuestion(t *testing.T) {
	missing, _ := startCodedUpstream(t, dns.RcodeNameError)
	second, asked := startCodedUpstream(t, dns.RcodeSuccess)
	server := serverOver(missing, second)

	if answer := ask(server, "www.example.com"); answer == nil || answer.Rcode != dns.RcodeNameError {
		t.Fatalf("answered %v, want NXDOMAIN", answer)
	}
	if asked.Load() != 0 {
		t.Error("the next server was asked about a name the first said does not exist")
	}
}

// startWrongUpstream answers every question about another name.
func startWrongUpstream(t *testing.T) string {
	t.Helper()
	connection, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port to listen on: %v", err)
	}
	server := &dns.Server{
		PacketConn: connection,
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			other := request.Copy()
			other.Question[0].Name = "elsewhere.example."
			response := new(dns.Msg)
			response.SetReply(other)
			response.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: "elsewhere.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("203.0.113.66"),
			}}
			_ = writer.WriteMsg(response)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return connection.LocalAddr().String()
}

func TestAReplyToAnotherQuestionIsNotTheAnswer(t *testing.T) {
	answering := startUpstream(t, insideTheTunnel)
	server := serverOver(startWrongUpstream(t), answering.address)

	if got := answerFor(t, server, "www.example.com"); got != insideTheTunnel {
		t.Errorf("answered %s, want the server that answered the question asked", got)
	}
}

func TestAReplyWhoseNameDiffersInCaseOnlyIsTheAnswer(t *testing.T) {
	request := new(dns.Msg)
	request.SetQuestion("www.Example.com.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Question[0].Name = "WWW.example.COM."

	if !answers(request, response) {
		t.Error("a reply differing only in the case of the name was refused")
	}
}

// BenchmarkAnExpirySweepThatRemovesNothing is the minute's sweep over ten
// thousand routes, none of them due: the time the answers wait on the lock.
func BenchmarkAnExpirySweepThatRemovesNothing(b *testing.B) {
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)
	moment := time.Unix(1_800_000_000, 0)
	observer.now = func() time.Time { return moment }
	answers := make([]Answer, 0, 10_000)
	for index := range 10_000 {
		answers = append(answers, Answer{
			Name:    "a.ru",
			Address: netip.AddrFrom4([4]byte{198, 18, byte(index / 256), byte(index)}),
			TTL:     dnswire.MaximumLifetime,
		})
	}
	observer.Observe(answers)
	if held := observer.Held(); held.Routes != len(answers) {
		b.Fatalf("held %d routes, want %d", held.Routes, len(answers))
	}

	b.ReportAllocs()
	for b.Loop() {
		if removed := observer.Expire(); len(removed) != 0 {
			b.Fatalf("removed %d routes", len(removed))
		}
	}
}

// One address answered under two names, for 6 and 20 minutes. The rule of the first
// changes at the 10th, when only the second still holds the address.
func TestNewRulesForANameThatRanOutLeaveTheAddressToTheNameStillHoldingIt(t *testing.T) {
	router := newFakeRouter()
	blocker := &fakeBlocker{}
	observer := NewObserver(NameRules([]Rule{
		{Kind: KindDomain, Value: "short.example.org", Direction: DirectionBypass},
		{Kind: KindDomain, Value: "long.example.org", Direction: DirectionBypass},
	}, DirectionTunnel), router, nil, blocker)
	moment := time.Unix(1_800_000_000, 0)
	observer.now = func() time.Time { return moment }
	shared := netip.MustParsePrefix("198.51.100.9/32")
	observer.Observe([]Answer{
		{Name: "long.example.org", Address: shared.Addr(), TTL: 20 * time.Minute},
		{Name: "short.example.org", Address: shared.Addr(), TTL: 6 * time.Minute},
	})

	observer.now = func() time.Time { return moment.Add(10 * time.Minute) }
	observer.SetRules(NameRules([]Rule{
		{Kind: KindDomain, Value: "short.example.org", Direction: DirectionBlock},
		{Kind: KindDomain, Value: "long.example.org", Direction: DirectionBypass},
	}, DirectionTunnel))

	if len(blocker.refused) != 0 {
		t.Errorf("refused %v for a name whose answer ran out", blocker.refused)
	}
	if direction, routed := router.added[shared]; !routed || direction != DirectionBypass {
		t.Errorf("the address is routed %v, %v; want past the tunnel for the name still holding it", direction, routed)
	}
}

// startHTTPSUpstream answers every question with [record] alone.
func startHTTPSUpstream(t *testing.T, record *dns.HTTPS) string {
	t.Helper()
	connection, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port to listen on: %v", err)
	}
	server := &dns.Server{
		PacketConn: connection,
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			response := new(dns.Msg)
			response.SetReply(request)
			answer := dns.Copy(record).(*dns.HTTPS)
			answer.Hdr.Name = request.Question[0].Name
			response.Answer = []dns.RR{answer}
			_ = writer.WriteMsg(response)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return connection.LocalAddr().String()
}

func TestAnAnswerWhoseRouteAMoveTookBackIsNotSentWithItsOwnLifetime(t *testing.T) {
	record := httpsAnswer("www.example.ru.", ".", 1, "198.51.100.7")
	record.Hdr.Ttl = 86400
	record.Value = append(record.Value, &dns.SVCBECHConfig{ECH: echConfigs("cloudflare-ech.com")})
	address := startHTTPSUpstream(t, record)
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)
	judging, judged := make(chan struct{}), make(chan struct{})
	observer.DecideExposureBy(func(string, []netip.Addr) bool {
		close(judging)
		<-judged
		return false
	})
	server := &Server{
		observer: observer,
		servers:  routedNormally(withPort([]string{address})),
		client:   &dns.Client{Timeout: time.Second},
		stopped:  make(chan struct{}),
	}

	request := new(dns.Msg)
	request.SetQuestion("www.example.ru.", dns.TypeHTTPS)
	writer := &recordingWriter{}
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		server.handle(writer, request)
	}()
	<-judging
	moved := make(chan struct{})
	go func() {
		defer close(moved)
		server.MoveTo(nil, nil)
	}()
	select {
	case <-moved:
	case <-time.After(100 * time.Millisecond):
	}
	close(judged)
	<-answered
	<-moved

	if writer.written == nil || len(writer.written.Answer) == 0 {
		t.Fatalf("the name was not answered: %v", writer.written)
	}
	if got, most := writer.written.Answer[0].Header().Ttl, uint32(dnswire.MaximumLifetime/time.Second); got > most {
		t.Errorf("TTL = %d past the move, want at most the route lifetime %d", got, most)
	}
}

func askType(server *Server, name string, kind uint16) *dns.Msg {
	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn(name), kind)
	writer := &recordingWriter{}
	server.handle(writer, request)
	return writer.written
}

func TestARecordedNameIsAnsweredAheadOfEveryResolver(t *testing.T) {
	server := serverBetween(t, zoneRules(DirectionBypass, DirectionTunnel), Upstream{
		Local: true,
		Records: dnsrecord.New([]dnsrecord.Record{
			{Name: "api.stand.example", IPv4: "192.0.2.40", IPv6: "2001:db8::40"},
			{Name: "db.stand.example", IPv4: "192.0.2.41"},
			{Name: "nas.lan", IPv4: "192.0.2.42"},
			{Name: "open.example", IPv4: "192.0.2.43"},
		}),
		Rules: NameResolvers([]ResolverRule{
			{Kind: KindZone, Value: "stand.example", Resolver: netip.MustParseAddr("127.0.0.1")},
			{Kind: KindDomain, Value: "db.stand.example", Resolver: netip.MustParseAddr("127.0.0.1")},
		}),
		Zones:     lanZones(),
		InTheOpen: dnswire.NewInTheOpen([]string{"open.example"}),
	})

	for _, check := range []struct {
		name string
		kind uint16
		want string
	}{
		{"api.stand.example", dns.TypeA, "192.0.2.40"},
		{"api.stand.example", dns.TypeAAAA, "2001:db8::40"},
		{"db.stand.example", dns.TypeA, "192.0.2.41"},
		{"db.stand.example", dns.TypeAAAA, ""},
		{"api.stand.example", dns.TypeHTTPS, ""},
		{"_8443._https.api.stand.example", dns.TypeHTTPS, ""},
		{"nas.lan", dns.TypeA, "192.0.2.42"},
		{"open.example", dns.TypeA, "192.0.2.43"},
	} {
		answer := askType(server, check.name, check.kind)
		if answer == nil || answer.Rcode != dns.RcodeSuccess {
			t.Errorf("%s %s: no answer: %v", check.name, dns.TypeToString[check.kind], answer)
			continue
		}
		got := ""
		if len(answer.Answer) > 0 {
			address, _ := addressOf(answer.Answer[0])
			got = address.String()
		}
		if got != check.want {
			t.Errorf("%s %s answered %q, want %q", check.name, dns.TypeToString[check.kind], got, check.want)
		}
	}

	for name, want := range map[string]ResolverChoice{
		"api.stand.example":    ResolverRecord,
		"v2.api.stand.example": ResolverNamed,
		"www.example.com":      ResolverTunnel,
	} {
		if choice, _ := server.ResolverOf(name); choice != want {
			t.Errorf("%s is asked at %s, want %s", name, choice, want)
		}
	}
}

func TestARecordedAddressIsRoutedAsAnyOtherAnswer(t *testing.T) {
	upstream := startUpstream(t, "198.51.100.7")
	server := serverOn(upstream)
	server.upstream.Records = dnsrecord.New([]dnsrecord.Record{{Name: "stand.example.ru", IPv4: "192.0.2.40"}})
	now := time.Unix(1700000000, 0)
	server.observer.now = func() time.Time { return now }

	answer := ask(server, "stand.example.ru")
	if answer == nil || len(answer.Answer) != 1 || answer.Answer[0].Header().Ttl != dnsrecord.TTL {
		t.Fatalf("answered %v", answer)
	}
	router := server.observer.router.(*fakeRouter)
	destination := netip.MustParsePrefix("192.0.2.40/32")
	if router.added[destination] != DirectionBypass {
		t.Errorf("routed %v, want the recorded address past the tunnel", router.added)
	}
	if asked := upstream.names(); len(asked) != 0 {
		t.Errorf("a recorded name was asked upstream: %v", asked)
	}

	now = now.Add(dnswire.MinimumLifetime)
	if removed := server.observer.Expire(); !slices.Equal(removed, []netip.Prefix{destination}) {
		t.Errorf("expired %v, want the route of the record", removed)
	}
}

func TestARecordOfARefusedNameDoesNotAct(t *testing.T) {
	upstream := startUpstream(t, "198.51.100.7")
	server := serverOn(upstream)
	blocker := &fakeBlocker{}
	server.observer = NewObserver(zoneRules(DirectionBlock, DirectionTunnel), newFakeRouter(), nil, blocker)
	server.upstream.Records = dnsrecord.New([]dnsrecord.Record{{Name: "ads.example.ru", IPv4: "192.0.2.60"}})

	if got := answerFor(t, server, "ads.example.ru"); got != "198.51.100.7" {
		t.Errorf("answered %s, want the address the refusal closes", got)
	}
	if choice, _ := server.ResolverOf("ads.example.ru"); choice == ResolverRecord {
		t.Error("the record of a refused name is named as its answerer")
	}

	server.observer.SetRules(zoneRules(DirectionBypass, DirectionTunnel))
	if got := answerFor(t, server, "ads.example.ru"); got != "192.0.2.60" {
		t.Errorf("answered %s once the refusal was gone, want the record", got)
	}
}

func TestAnAnswerOfThisMachineIsNeitherRoutedNorRefused(t *testing.T) {
	for _, direction := range []Direction{DirectionBypass, DirectionBlock} {
		router, blocker := newFakeRouter(), &fakeBlocker{}
		observer := NewObserver(zoneRules(direction, DirectionTunnel), router, nil, blocker)
		for _, address := range []string{"127.0.0.1", "::1", "0.0.0.0"} {
			observer.Observe([]Answer{{Name: "dev.example.ru", Address: netip.MustParseAddr(address), TTL: time.Minute}})
		}
		if len(router.added) > 0 || observer.Held().Refusals > 0 {
			t.Errorf("%s: an answer of this machine was acted on: %v", direction, router.added)
		}
	}
}

func packed(f *testing.F, response *dns.Msg) []byte {
	f.Helper()
	wire, err := response.Pack()
	if err != nil {
		f.Fatal(err)
	}
	return wire
}

func FuzzRoutingAnAnswer(f *testing.F) {
	chained := new(dns.Msg)
	chained.SetQuestion("example.ru.", dns.TypeA)
	chained.Answer = []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: "example.ru.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 3600}, Target: "edge.example.net."},
		&dns.A{Hdr: dns.RR_Header{Name: "edge.example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600}, A: net.ParseIP("198.51.100.7")},
	}
	f.Add(packed(f, chained))
	hinted := httpsResponse(&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("198.51.100.8")}})
	hinted.Answer[0].(*dns.HTTPS).Target = "svc.example.net."
	hinted.Extra = []dns.RR{
		&dns.AAAA{Hdr: dns.RR_Header{Name: "svc.example.net.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 600}, AAAA: net.ParseIP("2001:db8::8")},
	}
	f.Add(packed(f, hinted))
	f.Fuzz(func(t *testing.T, wire []byte) {
		response := new(dns.Msg)
		if err := response.Unpack(wire); err != nil {
			return
		}
		answers := answersOf(response)
		for _, answer := range answers {
			if !answer.Address.IsValid() {
				t.Fatalf("an answer without an address: %+v", answer)
			}
		}

		observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)
		observer.Observe(answers)
		var before []uint32
		for _, section := range [][]dns.RR{response.Answer, response.Extra} {
			for _, record := range section {
				before = append(before, record.Header().Ttl)
			}
		}
		observer.ClampTTLs(response)
		index := 0
		for _, section := range [][]dns.RR{response.Answer, response.Extra} {
			for _, record := range section {
				if record.Header().Ttl > before[index] {
					t.Fatalf("TTL %d raised to %d", before[index], record.Header().Ttl)
				}
				index++
			}
		}
	})
}
