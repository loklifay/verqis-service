package route

import (
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"go4.org/netipx"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"verqis-service/internal/within"
)

func mustPrefix(t *testing.T, text string) netip.Prefix {
	t.Helper()
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	return prefix
}

// Counted rather than read: 2.0.0.0/7 and 2.0.0.0/8 look alike and only one leaves
// a hole.
func TestSplitDefaultCoversEverythingButTheFirstBlock(t *testing.T) {
	var covered netipx.IPSetBuilder
	for _, prefix := range SplitDefault() {
		if prefix.Addr().Is4() {
			covered.AddPrefix(prefix)
		}
	}
	got, err := covered.IPSet()
	if err != nil {
		t.Fatalf("the prefixes do not form a set: %v", err)
	}

	var expected netipx.IPSetBuilder
	expected.AddPrefix(mustPrefix(t, "0.0.0.0/0"))
	expected.RemovePrefix(mustPrefix(t, "0.0.0.0/8"))
	want, err := expected.IPSet()
	if err != nil {
		t.Fatalf("the expectation does not form a set: %v", err)
	}

	if !got.Equal(want) {
		t.Errorf("covered %v, want everything above 0.0.0.0/8", got.Prefixes())
	}
}

func TestSplitDefaultIsNeverTheDefaultRoute(t *testing.T) {
	for _, prefix := range SplitDefault() {
		if prefix.Bits() == 0 {
			t.Errorf("%v is the default route itself", prefix)
		}
	}
}

func TestSplitDefaultCarriesGlobalUnicastV6(t *testing.T) {
	var found []netip.Prefix
	for _, prefix := range SplitDefault() {
		if prefix.Addr().Is6() {
			found = append(found, prefix)
		}
	}
	if len(found) != 1 || found[0] != mustPrefix(t, "2000::/3") {
		t.Errorf("IPv6 prefixes = %v, want [2000::/3]", found)
	}
}

func TestPrefixesAndAddressesSplitByFamily(t *testing.T) {
	prefixes := []netip.Prefix{
		mustPrefix(t, "10.0.0.1/32"),
		mustPrefix(t, "fd00::1/128"),
		mustPrefix(t, "192.168.0.0/24"),
	}
	if got := prefixesOf(prefixes, familyV4); len(got) != 2 {
		t.Errorf("IPv4 prefixes = %v, want two", got)
	}
	if got := prefixesOf(prefixes, familyV6); len(got) != 1 {
		t.Errorf("IPv6 prefixes = %v, want one", got)
	}

	addresses := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("2606:4700:4700::1111"),
	}
	if got := addressesOf(addresses, familyV4); len(got) != 1 || got[0] != addresses[0] {
		t.Errorf("IPv4 addresses = %v", got)
	}
	if got := addressesOf(addresses, familyV6); len(got) != 1 || got[0] != addresses[1] {
		t.Errorf("IPv6 addresses = %v", got)
	}
}

func TestFamilyOfFollowsTheAddress(t *testing.T) {
	cases := map[string]winipcfg.AddressFamily{
		"1.2.3.4":            familyV4,
		"2001:db8::1":        familyV6,
		"::":                 familyV6,
		"0.0.0.0":            familyV4,
		"fe80::1%Ethernet 2": familyV6,
	}
	for input, want := range cases {
		if got := familyOf(netip.MustParseAddr(input)); got != want {
			t.Errorf("%s is family %d, want %d", input, got, want)
		}
	}

	if got := unspecified(familyV4); got != netip.IPv4Unspecified() {
		t.Errorf("the IPv4 next hop is %v", got)
	}
	if got := unspecified(familyV6); got != netip.IPv6Unspecified() {
		t.Errorf("the IPv6 next hop is %v", got)
	}
}

func TestDadStateNames(t *testing.T) {
	cases := map[winipcfg.DadState]string{
		winipcfg.DadStateTentative:  "tentative",
		winipcfg.DadStateDuplicate:  "duplicate",
		winipcfg.DadStateDeprecated: "deprecated",
		winipcfg.DadStatePreferred:  "preferred",
		winipcfg.DadStateInvalid:    "absent",
	}
	for state, want := range cases {
		if got := dadStateName(state); got != want {
			t.Errorf("state %d is %q, want %q", state, got, want)
		}
	}
}

func TestInterfaceIndexRefusesTheZeroAddress(t *testing.T) {
	if index, err := InterfaceIndexFor(netip.Addr{}); err == nil {
		t.Errorf("the zero address answered with interface %d", index)
	}
}

func TestWaitEndsOnTheNotification(t *testing.T) {
	registered := make(chan func(), 1)
	arrived := atomic.Bool{}
	watch := func(notify func()) (func(), error) {
		registered <- notify
		return func() {}, nil
	}

	done := make(chan bool, 1)
	go func() {
		done <- waitFor(arrived.Load, time.Minute, watch)
	}()

	wake := within.Receive(t, registered, "the wait to register its watch")
	arrived.Store(true)
	wake()

	select {
	case got := <-done:
		if !got {
			t.Fatal("the wait ended without the thing it waited for")
		}
	case <-time.After(pollInterval / 2):
		t.Fatal("the wait did not end on the notification")
	}
}

func TestWaitStillAnswersWithoutAWatch(t *testing.T) {
	refused := func(func()) (func(), error) { return nil, errors.New("no") }

	for name, watch := range map[string]func(func()) (func(), error){
		"refused": refused,
		"nil":     nil,
	} {
		if !waitFor(func() bool { return true }, time.Minute, watch) {
			t.Errorf("%s: a wait for something already true did not end", name)
		}
		if waitFor(func() bool { return false }, time.Millisecond, watch) {
			t.Errorf("%s: a wait for something that never happens ended in success", name)
		}
	}
}

func TestTheSystemResolversNameEachAddressOnce(t *testing.T) {
	resolvers, err := SystemResolvers(0)
	if err != nil {
		t.Fatalf("the resolvers were not read: %v", err)
	}
	seen := map[string]bool{}
	for _, resolver := range resolvers {
		if seen[resolver.String()] {
			t.Errorf("%s is named twice", resolver)
		}
		seen[resolver.String()] = true
	}
}

func TestAnotherAddressGoesInBeforeTheOldComesOff(t *testing.T) {
	prefixes := func(texts ...string) []netip.Prefix {
		var list []netip.Prefix
		for _, text := range texts {
			list = append(list, mustPrefix(t, text))
		}
		return list
	}
	clashing, missing, stale := readdressSteps(
		prefixes("10.8.1.2/32", "fd00::2/128", "10.8.1.9/24"),
		prefixes("10.8.1.2/32", "10.9.0.5/32", "10.8.1.9/32"),
	)
	if !slices.Equal(clashing, prefixes("10.8.1.9/24")) {
		t.Errorf("clashing = %v, want the address under its other length", clashing)
	}
	if !slices.Equal(missing, prefixes("10.9.0.5/32", "10.8.1.9/32")) {
		t.Errorf("missing = %v, want the new addresses alone", missing)
	}
	if !slices.Equal(stale, prefixes("fd00::2/128")) {
		t.Errorf("stale = %v, want the family the server no longer names", stale)
	}
}

// A machine with IPv6 switched off has no IPv6 row on the adapter, and Windows
// refuses an address of the family: another server must not fail on it.
func TestAnAddressOfAFamilyTheAdapterIsNotBoundInIsLeftOut(t *testing.T) {
	asked := map[winipcfg.AddressFamily]int{}
	kept, err := keepBound(
		[]netip.Prefix{mustPrefix(t, "10.8.1.2/32"), mustPrefix(t, "fd00::2/128"), mustPrefix(t, "fd00::3/128")},
		func(family winipcfg.AddressFamily) (bool, error) {
			asked[family]++
			return family == familyV4, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(kept, []netip.Prefix{mustPrefix(t, "10.8.1.2/32")}) {
		t.Errorf("kept %v, want the IPv4 address alone", kept)
	}
	if asked[familyV4] != 1 || asked[familyV6] != 1 {
		t.Errorf("asked %v, want each family once", asked)
	}
}

func TestAFamilyThatWouldNotReadFailsTheReaddressing(t *testing.T) {
	failed := errors.New("the interface table would not read")
	_, err := keepBound([]netip.Prefix{mustPrefix(t, "fd00::2/128")},
		func(winipcfg.AddressFamily) (bool, error) { return false, failed })
	if !errors.Is(err, failed) {
		t.Errorf("err = %v, want the failed read rather than the family dropped", err)
	}
}

func TestAnAdapterTheMachineDoesNotHaveIsNotOneWithoutTheFamily(t *testing.T) {
	const ethernet = 6
	adapter := &Adapter{luid: winipcfg.LUID(ethernet<<48 | 0xfffffe<<24)}
	if _, err := adapter.CarriesIPv6(); err == nil {
		t.Error("a missing adapter read as one without IPv6, want an error")
	}
}

func TestTheAdapterAddsAndRemovesTheSameRouteForAPrefix(t *testing.T) {
	adapter := &Adapter{luid: winipcfg.LUID(42)}
	for _, test := range []struct{ prefix, destination, nextHop string }{
		{"10.1.2.3/16", "10.1.0.0/16", "0.0.0.0"},
		{"2001:db8::1/32", "2001:db8::/32", "::"},
	} {
		item := adapter.routeTo(netip.MustParsePrefix(test.prefix))
		want := entry{
			destination: netip.MustParsePrefix(test.destination),
			luid:        adapter.luid,
			nextHop:     netip.MustParseAddr(test.nextHop),
		}
		if item != want {
			t.Errorf("%s: got %+v, want %+v", test.prefix, item, want)
		}
	}
}

func TestAnInterfaceTheMachineDoesNotHaveReadsAsGone(t *testing.T) {
	const ethernet = 6
	missing := winipcfg.LUID(ethernet<<48 | 0xfffffe<<24)
	_, err := LUIDCounters(uint64(missing))
	if !errors.Is(err, ErrInterfaceGone) {
		t.Errorf("reading a missing interface = %v, want it gone", err)
	}
}

func TestAWithdrawnRuleLeavesTheRouteThatStoodBeforeIt(t *testing.T) {
	table := newFakeTable()
	adapter := &Adapter{luid: winipcfg.LUID(43), table: table}
	t.Cleanup(func() { metRoutes.forget(adapter.luid) })
	onLink := adapter.routeTo(mustPrefix(t, "10.8.1.0/24"))
	table.standing[onLink] = true
	prefixes := []netip.Prefix{mustPrefix(t, "10.8.1.0/24"), mustPrefix(t, "203.0.113.0/24")}
	laid := adapter.routeTo(prefixes[1])

	for _, attempt := range []string{"the lay", "a retry of it"} {
		if _, err := adapter.SetRoutes(prefixes, 0, nil); err != nil {
			t.Fatalf("%s failed: %v", attempt, err)
		}
	}
	stayed, err := adapter.RemoveRoutes(prefixes, 0)
	if err != nil || len(stayed) > 0 {
		t.Fatalf("the routes did not come off: %v, %v stayed", err, stayed)
	}

	if !table.standing[onLink] {
		t.Error("the route that stood before the rule was taken with it")
	}
	if table.standing[laid] {
		t.Error("the route the rule laid outlived it")
	}
}

func TestARouteTheAdapterNeverLaidComesOffAsAsked(t *testing.T) {
	table := newFakeTable()
	adapter := &Adapter{luid: winipcfg.LUID(44), table: table}
	t.Cleanup(func() { metRoutes.forget(adapter.luid) })
	engines := adapter.routeTo(mustPrefix(t, "10.8.0.0/16"))
	table.standing[engines] = true

	if _, err := adapter.RemoveRoutes([]netip.Prefix{engines.destination}, 0); err != nil {
		t.Fatalf("the route did not come off: %v", err)
	}
	if table.standing[engines] {
		t.Error("the engine's route stayed")
	}
}

func TestARouteThatStandsUnderTheNextSessionOnTheSameLUIDStays(t *testing.T) {
	table := newFakeTable()
	adapter := &Adapter{luid: winipcfg.LUID(45), table: table}
	t.Cleanup(func() { ForgetRoutes(uint64(adapter.luid)) })
	prefixes := []netip.Prefix{mustPrefix(t, "10.8.1.0/24")}
	onLink := adapter.routeTo(prefixes[0])
	if _, err := adapter.SetRoutes(prefixes, 0, nil); err != nil {
		t.Fatalf("the first session's lay failed: %v", err)
	}
	// The adapter goes with the session, and the next one stands on its own route.
	delete(table.standing, onLink)
	ForgetRoutes(uint64(adapter.luid))
	table.standing[onLink] = true

	if _, err := adapter.SetRoutes(prefixes, 0, nil); err != nil {
		t.Fatalf("the next session's lay failed: %v", err)
	}
	if _, err := adapter.RemoveRoutes(prefixes, 0); err != nil {
		t.Fatalf("the rule did not come off: %v", err)
	}
	if !table.standing[onLink] {
		t.Error("the next session took the route its adapter stood on")
	}
}

// refusingTable takes no route.
type refusingTable struct{ fakeTable }

var errRefused = errors.New("the interface is gone")

func (*refusingTable) add(entry, uint32) error { return errRefused }

func TestEveryRouteThatDidNotGoInIsToldWithItsOwnFailure(t *testing.T) {
	entries := make([]entry, keptFailures+1)
	for index := range entries {
		entries[index] = entry{destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{5, 8, 0, byte(index)}), 32)}
	}
	told := map[entry]error{}

	laid, err := lay(&refusingTable{}, entries, 0, nil,
		func(item entry) { t.Errorf("%v was told as another's", item) },
		func(item entry, cause error) { told[item] = cause },
		func(item entry) { t.Errorf("%v was left untried", item) },
	)

	if laid != 0 || !errors.Is(err, errRefused) || len(told) != len(entries) {
		t.Errorf("%d laid, %d told, %v", laid, len(told), err)
	}
	for item, cause := range told {
		if cause != errRefused {
			t.Errorf("%v was told %v, want the table's own failure", item, cause)
		}
	}
}
