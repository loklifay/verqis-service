package killswitch

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/windows"

	"verqis-service/internal/retry"
	"verqis-service/internal/splittunnel"
	"verqis-service/internal/wfp"
)

// go test caches a skip without regard to privilege, so an elevated rerun of an
// unchanged package replays it.
const elevationSkip = "not elevated, so the engine will not be written to " +
	"— and `go test` caches this verdict, so an elevated rerun needs -count=1"

var smokeSublayer = windows.GUID{
	Data1: 0x2c7f9d18,
	Data2: 0x4e5a,
	Data3: 0x4d02,
	Data4: [8]byte{0xa1, 0x63, 0x77, 0x0e, 0x59, 0xb4, 0x3c, 0x28},
}

// Installs only the permits, never the block, in a dynamic session: what is
// checked is that the engine accepts each value layout.
func TestWindowsAcceptsEveryPermitOfThePlan(t *testing.T) {
	engine, err := wfp.Open("Verqis kill switch smoke test",
		"Installs the permits of the kill switch and takes them down again", true)
	if err != nil {
		t.Skipf("no WFP engine: %v", err)
	}
	defer engine.Close()

	application, err := wfp.CurrentApplicationID()
	if err != nil {
		t.Fatalf("could not name this executable: %v", err)
	}
	defer application.Free()

	plan := planBlocking(1, prefixes(t,
		"10.0.0.0/8", "192.168.0.0/16", "224.0.0.0/24", "fe80::/10", "ff02::/16",
	), []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("2606:4700:4700::1111"),
	})
	plan = append(plan, planInvisible(1, prefixes(t, "192.168.0.0/16", "fe80::/10"),
		[]uint16{8080, 8443})...)

	installed := 0
	err = engine.InTransaction(func() error {
		if err := engine.AddSublayer(wfp.Sublayer{
			Key:         smokeSublayer,
			Name:        "Verqis-Kill-Switch-Smoke",
			Description: "Taken down as the test ends",
		}); err != nil {
			return err
		}
		for _, filter := range plan {
			if !filter.Permit {
				continue
			}
			wanted := blockFilterFor(filter, application, nil)
			wanted.Sublayer = smokeSublayer
			if err := engine.AddFilter(wanted); err != nil {
				return err
			}
			installed++
		}
		return nil
	})
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// Needs administrator rights, run elevated to check the layouts.
		t.Skip(elevationSkip)
	}
	if err != nil {
		t.Fatalf("the engine refused a permit: %v", err)
	}
	if installed == 0 {
		t.Fatal("the plan had no permits to check")
	}
	t.Logf("%d permits accepted", installed)
}

var smokePersistentSublayer = windows.GUID{
	Data1: 0x8d3f61c4,
	Data2: 0x2a07,
	Data3: 0x4f6b,
	Data4: [8]byte{0xb9, 0x4d, 0x1e, 0x62, 0x08, 0xa5, 0x7c, 0x33},
}

var smokeProvider = windows.GUID{
	Data1: 0x47b0e592,
	Data2: 0x6c18,
	Data3: 0x4d84,
	Data4: [8]byte{0xa0, 0x5e, 0x39, 0xcc, 0x74, 0x21, 0x6f, 0x0b},
}

// Checks the persistent and boot-time rules and the listing against the engine.
// Permits only, so anything a failure leaves behind decides nothing.
func TestWindowsKeepsAPersistentSetAndGivesItBack(t *testing.T) {
	engine, err := wfp.Open("Verqis kill switch persistence test",
		"Writes a persistent set, counts it and removes it again", false)
	if err != nil {
		t.Skipf("no WFP engine: %v", err)
	}
	defer engine.Close()

	application, err := wfp.CurrentApplicationID()
	if err != nil {
		t.Fatalf("could not name this executable: %v", err)
	}
	defer application.Free()

	if err = engine.AddProvider(wfp.Provider{
		Key:         smokeProvider,
		Name:        "Verqis-Kill-Switch-Smoke-Provider",
		Description: "Removed as the test ends",
		Persistent:  true,
	}); errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// Needs administrator rights, run elevated to check the lifetimes.
		t.Skip(elevationSkip)
	} else if err != nil {
		t.Fatalf("the engine refused the provider: %v", err)
	}
	defer func() {
		if removed, err := releaseSmokeSet(engine); err != nil {
			t.Errorf("the persistent set did not come off: %v", err)
		} else {
			t.Logf("%d live and %d boot-time filters removed", removed.Filters, removed.BootTime)
		}
	}()

	permits := 0
	plan := planBlocking(7, prefixes(t, "192.168.0.0/16", "fe80::/10"), []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("2606:4700:4700::1111"),
	})
	plan = append(plan, planInvisible(7, prefixes(t, "192.168.0.0/16"), []uint16{8080})...)
	var composed wfp.Composition
	for _, life := range []lifetime{
		{sublayer: smokePersistentSublayer, provider: &smokeProvider, persistent: true, composed: &composed},
		{sublayer: smokePersistentSublayer, provider: &smokeProvider, bootTime: true},
	} {
		err = engine.InTransaction(func() error {
			if err := engine.AddSublayer(wfp.Sublayer{
				Key:         smokePersistentSublayer,
				Name:        "Verqis-Kill-Switch-Smoke-Persistent",
				Description: "Removed as the test ends",
				Provider:    &smokeProvider,
				Persistent:  true,
			}); err != nil {
				return err
			}
			for _, filter := range plan {
				if !filter.Permit {
					continue
				}
				permits++
				if err := addAll(engine, []blockFilter{filter}, application, life); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("the engine refused a set that has to last: %v", err)
		}
	}
	if permits == 0 {
		t.Fatal("the plan had no permits to check")
	}

	// Once BFE is up boot-time filters are stored apart, so both scopes are counted.
	live, err := engine.CountFiltersIn(smokePersistentSublayer, wfp.Live, killSwitchLayers...)
	if err != nil {
		t.Fatalf("the live filters could not be counted: %v", err)
	}
	boot, err := engine.CountFiltersIn(smokePersistentSublayer, wfp.BootTime, killSwitchLayers...)
	if err != nil {
		t.Fatalf("the boot-time filters could not be counted: %v", err)
	}
	if live+boot != permits {
		t.Errorf("wrote %d permits, found %d live and %d boot-time", permits, live, boot)
	}
	_, standing, err := engine.SurveyFiltersOf(smokePersistentSublayer, nil, wfp.Live, killSwitchLayers...)
	if err != nil {
		t.Fatalf("the live filters could not be read: %v", err)
	}
	if standing.Digest() != composed.Digest() {
		t.Error("the set read back from the engine composes otherwise than the set put in")
	}
}

// Measured, not documented: a dynamic session's filters in the strict set's
// persistent sublayer, without its provider, stay out of its count, its
// composition and its removal. Permits only.
func TestWindowsKeepsTheAnswersApartFromThePersistentSet(t *testing.T) {
	engine, err := wfp.Open("Verqis kill switch answers test",
		"Writes a persistent set beside a dynamic one and removes both", false)
	if err != nil {
		t.Skipf("no WFP engine: %v", err)
	}
	defer engine.Close()

	application, err := wfp.CurrentApplicationID()
	if err != nil {
		t.Fatalf("could not name this executable: %v", err)
	}
	defer application.Free()

	if err = engine.AddProvider(wfp.Provider{
		Key:         smokeProvider,
		Name:        "Verqis-Kill-Switch-Smoke-Provider",
		Description: "Removed as the test ends",
		Persistent:  true,
	}); errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip(elevationSkip)
	} else if err != nil {
		t.Fatalf("the engine refused the provider: %v", err)
	}
	defer func() {
		if _, err := releaseSmokeSet(engine); err != nil {
			t.Errorf("the persistent set did not come off: %v", err)
		}
	}()

	var persistent []blockFilter
	for _, filter := range planBlocking(7, prefixes(t, "192.168.0.0/16"), nil) {
		if filter.Permit {
			persistent = append(persistent, filter)
		}
	}
	var composed wfp.Composition
	err = engine.InTransaction(func() error {
		if err := engine.AddSublayer(wfp.Sublayer{
			Key:         smokePersistentSublayer,
			Name:        "Verqis-Kill-Switch-Smoke-Persistent",
			Description: "Removed as the test ends",
			Provider:    &smokeProvider,
			Persistent:  true,
		}); err != nil {
			return err
		}
		return addAll(engine, persistent, application, lifetime{
			sublayer: smokePersistentSublayer, provider: &smokeProvider, persistent: true, composed: &composed,
		})
	})
	if err != nil {
		t.Fatalf("the engine refused the persistent set: %v", err)
	}

	book := answerBook{}
	for _, destination := range prefixes(t, "203.0.113.7/32", "2001:db8::7/128") {
		book[destination] = struct{}{}
	}
	var keys []windows.GUID
	dynamic, err := openDynamicSet("Verqis kill switch answers test", "Taken down as the test ends", nil,
		func(engine *wfp.Engine, _ *wfp.AppID) (err error) {
			keys, err = addKeyed(engine, answerPermits(book.sorted()), nil, lifetime{sublayer: smokePersistentSublayer}, true)
			return err
		})
	if err != nil {
		t.Fatalf("the engine refused the answers beside the persistent set: %v", err)
	}
	var answers answerSet
	answers.adopt(dynamic, true, smokePersistentSublayer, keys)
	defer answers.drop()

	later := netip.MustParsePrefix("198.51.100.9/32")
	book[later] = struct{}{}
	if err := answers.add(later, book); err != nil {
		t.Fatalf("one more answer was refused: %v", err)
	}
	answersStanding := func() int {
		t.Helper()
		all, err := engine.CountFiltersIn(smokePersistentSublayer, wfp.Live, killSwitchLayers...)
		if err != nil {
			t.Fatalf("the sublayer could not be counted: %v", err)
		}
		ours, err := engine.CountFiltersOf(smokePersistentSublayer, &smokeProvider, wfp.Live, killSwitchLayers...)
		if err != nil {
			t.Fatalf("the persistent set could not be counted: %v", err)
		}
		return all - ours
	}
	if standing := answersStanding(); standing != 3 {
		t.Errorf("%d answer filters stand, want one per family and the later one", standing)
	}
	found, standing, err := engine.SurveyFiltersOf(smokePersistentSublayer, &smokeProvider, wfp.Live, killSwitchLayers...)
	if err != nil {
		t.Fatalf("the persistent set could not be read: %v", err)
	}
	if found != len(persistent) || standing.Digest() != composed.Digest() {
		t.Errorf("the persistent set reads %d filters composed otherwise, put in %d", found, len(persistent))
	}

	book.forget([]netip.Prefix{later})
	if err := answers.rebuild(book.sorted()); err != nil {
		t.Fatalf("the answers could not be laid again: %v", err)
	}
	if standing := answersStanding(); standing != 2 {
		t.Errorf("%d answer filters stand after one was forgotten, want 2", standing)
	}

	if err := engine.InTransaction(func() error {
		_, err := engine.DeleteFiltersOf(smokePersistentSublayer, &smokeProvider, wfp.Live, killSwitchLayers...)
		return err
	}); err != nil {
		t.Fatalf("the persistent set could not be taken off: %v", err)
	}
	if standing := answersStanding(); standing != 2 {
		t.Errorf("%d answer filters stand after the persistent set came off, want 2", standing)
	}
}

// Two transactions, as in the real release, so a refused sublayer delete does
// not roll the filters back.
func releaseSmokeSet(engine *wfp.Engine) (Removed, error) {
	var removed Removed
	err := engine.InTransaction(func() error {
		live, err := engine.DeleteFiltersIn(smokePersistentSublayer, wfp.Live, killSwitchLayers...)
		if err != nil {
			return err
		}
		boot, err := engine.DeleteFiltersIn(smokePersistentSublayer, wfp.BootTime, killSwitchLayers...)
		if err != nil {
			return err
		}
		removed = Removed{Filters: live, BootTime: boot}
		return nil
	})
	if err != nil {
		return Removed{}, err
	}

	return removed, engine.InTransaction(func() error {
		if err := engine.DeleteSublayer(smokePersistentSublayer); err != nil {
			return err
		}
		return engine.DeleteProvider(smokeProvider)
	})
}

var smokeSharedSublayer = windows.GUID{
	Data1: 0x5f21ba0d,
	Data2: 0x9c46,
	Data3: 0x4b71,
	Data4: [8]byte{0x8e, 0x35, 0x64, 0xd9, 0x1a, 0x77, 0x02, 0xe6},
}

// Measured, not documented: a filter naming another dynamic session's sublayer gets
// FWP_E_WRONG_SESSION. Permits only.
func TestWindowsRefusesAFilterInAnotherSessionsSublayer(t *testing.T) {
	application, err := wfp.CurrentApplicationID()
	if err != nil {
		t.Fatalf("could not name this executable: %v", err)
	}
	defer application.Free()

	plan := permitsOnly(planBlocking(0, nil, []netip.Addr{netip.MustParseAddr("1.1.1.1")}))
	if len(plan) == 0 {
		t.Fatal("the plan had no permits to check")
	}

	owner, err := wfp.Open("Verqis kill switch sublayer owner",
		"Creates a sublayer another session then tries to write into", true)
	if err != nil {
		t.Skipf("no WFP engine: %v", err)
	}
	defer owner.Close()

	err = owner.InTransaction(func() error {
		if err := owner.AddSublayer(wfp.Sublayer{
			Key:         smokeSharedSublayer,
			Name:        "Verqis-Kill-Switch-Smoke-Shared",
			Description: "Goes with the session that created it",
		}); err != nil {
			return err
		}
		return addAll(owner, plan, application, lifetime{sublayer: smokeSharedSublayer})
	})
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip(elevationSkip)
	}
	if err != nil {
		t.Fatalf("the first session was refused: %v", err)
	}

	stranger, err := wfp.Open("Verqis kill switch sublayer stranger",
		"Tries to write into the sublayer the first session created", true)
	if err != nil {
		t.Fatalf("the second session would not open: %v", err)
	}
	defer stranger.Close()

	// Adding the sublayer passes as already-exists counts as success, only the filter is refused.
	err = stranger.InTransaction(func() error {
		if err := stranger.AddSublayer(wfp.Sublayer{
			Key:         smokeSharedSublayer,
			Name:        "Verqis-Kill-Switch-Smoke-Shared",
			Description: "Already there, and that is the point",
		}); err != nil {
			return err
		}
		return addAll(stranger, plan, application, lifetime{sublayer: smokeSharedSublayer})
	})
	if !errors.Is(err, wfp.ErrWrongSession) {
		t.Fatalf(
			"a filter in another session's sublayer answered %v, want %v — if "+
				"Windows started allowing this, the fresh key per set is no "+
				"longer load-bearing and newSublayerKey can go",
			err, wfp.ErrWrongSession,
		)
	}
}

// A set in its own sublayer survives the previous session closing, which takes
// its own set with it. Permits only.
func TestWindowsKeepsADynamicSetWhenAnotherSessionCloses(t *testing.T) {
	application, err := wfp.CurrentApplicationID()
	if err != nil {
		t.Fatalf("could not name this executable: %v", err)
	}
	defer application.Free()

	plan := permitsOnly(planBlocking(0, nil, []netip.Addr{netip.MustParseAddr("1.1.1.1")}))
	if len(plan) == 0 {
		t.Fatal("the plan had no permits to check")
	}

	first, firstKey, err := smokeSet(plan, application)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip(elevationSkip)
	}
	if err != nil {
		t.Fatalf("the first set was refused: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			first.Close()
		}
	}()

	second, secondKey, err := smokeSet(plan, application)
	if err != nil {
		t.Fatalf("the second set was refused: %v", err)
	}
	defer second.Close()
	if firstKey == secondKey {
		t.Fatal("two sets drew the same sublayer key")
	}

	first.Close()
	closed = true

	after, err := second.CountFiltersIn(secondKey, wfp.Live, killSwitchLayers...)
	if err != nil {
		t.Fatalf("the filters could not be counted after the close: %v", err)
	}
	if after != len(plan) {
		t.Errorf(
			"%d filters of the standing set left after the previous session "+
				"closed, want %d",
			after, len(plan),
		)
	}

	gone, err := second.CountFiltersIn(firstKey, wfp.Live, killSwitchLayers...)
	if err != nil {
		t.Fatalf("the closed set could not be counted: %v", err)
	}
	if gone != 0 {
		t.Errorf("%d filters of the closed session are still standing", gone)
	}
}

// The guard counts a soft set from a session of its own, so the set has to show
// there while it stands and stop showing once taken down from outside.
func TestWindowsCountsADynamicSetFromAnotherSession(t *testing.T) {
	application, err := wfp.CurrentApplicationID()
	if err != nil {
		t.Fatalf("could not name this executable: %v", err)
	}
	defer application.Free()

	plan := permitsOnly(planBlocking(0, nil, []netip.Addr{netip.MustParseAddr("1.1.1.1")}))
	set, key, err := smokeSet(plan, application)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip(elevationSkip)
	}
	if err != nil {
		t.Fatalf("the set was refused: %v", err)
	}
	defer set.Close()

	outside, err := wfp.Open("Verqis kill switch count test", "Counts and removes another session's set", false)
	if err != nil {
		t.Fatalf("no second session: %v", err)
	}
	defer outside.Close()

	if counted, err := outside.CountFiltersIn(key, wfp.Live, killSwitchLayers...); err != nil || counted != len(plan) {
		t.Fatalf("another session counts %d filters (%v), want %d", counted, err, len(plan))
	}
	if _, err := outside.DeleteFiltersIn(key, wfp.Live, killSwitchLayers...); err != nil {
		t.Fatalf("the set could not be taken down from outside: %v", err)
	}
	if left, err := set.CountFiltersIn(key, wfp.Live, killSwitchLayers...); err != nil || left != 0 {
		t.Errorf("the session that owns the set still counts %d filters (%v)", left, err)
	}
}

// smokeSet writes one set as the soft mode does, in its own session and sublayer.
func smokeSet(
	plan []blockFilter, application *wfp.AppID,
) (*wfp.Engine, windows.GUID, error) {
	key, err := newSublayerKey()
	if err != nil {
		return nil, key, err
	}
	engine, err := wfp.Open("Verqis kill switch set",
		"One soft set, taken down as the test ends", true)
	if err != nil {
		return nil, key, err
	}
	if err = engine.InTransaction(func() error {
		if err := engine.AddSublayer(wfp.Sublayer{
			Key:         key,
			Name:        "Verqis-Kill-Switch-Smoke-Set",
			Description: "Goes with the session that created it",
		}); err != nil {
			return err
		}
		return addAll(engine, plan, application, lifetime{sublayer: key})
	}); err != nil {
		engine.Close()
		return nil, key, err
	}
	return engine, key, nil
}

// permitsOnly is what these tests are allowed to install.
func permitsOnly(plan []blockFilter) []blockFilter {
	kept := make([]blockFilter, 0, len(plan))
	for _, filter := range plan {
		if filter.Permit {
			kept = append(kept, filter)
		}
	}
	return kept
}

func TestADriverNobodyCanUseIsNotTriedAgain(t *testing.T) {
	for _, refusal := range []struct {
		err  error
		want Shortfall
	}{
		{splittunnel.ErrNotInstalled, ShortfallNoDriver},
		{fmt.Errorf("%w: original", splittunnel.ErrTaken), ShortfallNoDriver},
		{errors.New("ioctl 0x22a00c: the device is not ready"), ShortfallChildren},
	} {
		if got := childrenShortfall(refusal.err); got != refusal.want {
			t.Errorf("%v: short of %q, want %q", refusal.err, got, refusal.want)
		}
	}
}

// releases counts what the strict set's removal was asked, refusing the first
// [refusals].
type releases struct {
	asked    int
	refusals int
}

func (r *releases) release() (Removed, error) {
	r.asked++
	if r.asked <= r.refusals {
		return Removed{}, errors.New("the filter engine is busy")
	}
	return Removed{Filters: 4}, nil
}

func TestAStrictSetTheSoftOneCouldNotTakeDownIsTakenDownByTheRelease(t *testing.T) {
	removal := &releases{refusals: 1}
	filters := &WindowsFilters{releasePersistent: removal.release, guests: noGuests()}
	if err := filters.dropReplaced(standingPersistent); err == nil {
		t.Fatal("a strict set that stayed was taken for gone")
	}
	filters.standing = standingSession

	if err := filters.Release(); err != nil {
		t.Fatalf("the release failed: %v", err)
	}

	if removal.asked != 2 {
		t.Errorf("the strict set was asked off %d times, want twice", removal.asked)
	}
	if filters.persistentOwed {
		t.Error("a strict set that came off is still owed")
	}
}

func TestASoftInstallTakesDownAStrictSetOwedSinceTheLastOne(t *testing.T) {
	removal := &releases{refusals: 1}
	filters := &WindowsFilters{releasePersistent: removal.release, guests: noGuests()}
	_ = filters.dropReplaced(standingPersistent)

	if err := filters.dropReplaced(standingSession); err != nil {
		t.Fatalf("the retry failed: %v", err)
	}
	if removal.asked != 2 {
		t.Errorf("the strict set was asked off %d times, want twice", removal.asked)
	}
	if err := filters.dropReplaced(standingSession); err != nil || removal.asked != 2 {
		t.Errorf("a soft set with nothing owed asked again: %v, %d", err, removal.asked)
	}
}

// answerEngine stands in for the filters an [answerSet] lays again.
type answerEngine struct {
	refuse  bool
	laid    int
	letting []netip.Prefix
}

func (e *answerEngine) rebuild(answered []netip.Prefix) error {
	if e.refuse {
		return errors.New("the filter engine is busy")
	}
	e.laid++
	e.letting = answered
	return nil
}

func TestAForgottenDestinationIsClosedOnceTheEngineTakesIt(t *testing.T) {
	first, second := netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("192.0.2.2/32")
	for _, row := range []struct {
		name  string
		drop  func(*WindowsFilters)
		until func(*WindowsFilters)
		laid  int
		want  []netip.Prefix
	}{
		{"forgotten", func(filters *WindowsFilters) { filters.ForgetAnswers([]netip.Prefix{first}) },
			func(*WindowsFilters) {}, 1, []netip.Prefix{second}},
		{"not retained", func(filters *WindowsFilters) { filters.RetainAnswers([]netip.Prefix{second}) },
			func(*WindowsFilters) {}, 1, []netip.Prefix{second}},
		{"answered again before the retry", func(filters *WindowsFilters) { filters.ForgetAnswers([]netip.Prefix{first}) },
			func(filters *WindowsFilters) { _ = filters.PermitAnswer(first) }, 1, []netip.Prefix{first, second}},
		{"released before the retry", func(filters *WindowsFilters) { filters.ForgetAnswers([]netip.Prefix{first}) },
			func(filters *WindowsFilters) { _ = filters.Release() }, 0, []netip.Prefix{first, second}},
	} {
		t.Run(row.name, func(t *testing.T) {
			retries := &attempts{}
			engine := &answerEngine{refuse: true, letting: []netip.Prefix{first, second}}
			filters := &WindowsFilters{
				guests:         noGuests(),
				standing:       standingSession,
				answered:       answerBook{first: {}, second: {}},
				closing:        answerClosing{retry: setRetry{retry.Paced{Schedule: retries.schedule}}},
				rebuildAnswers: engine.rebuild,
			}
			row.drop(filters)

			engine.refuse = false
			row.until(filters)
			retries.run(t)

			if engine.laid != row.laid || !slices.Equal(engine.letting, row.want) {
				t.Errorf("laid %d times, letting out %v, want %d and %v", engine.laid, engine.letting, row.laid, row.want)
			}
			if len(retries.queued) != 0 {
				t.Error("another attempt waits with nothing owed")
			}
		})
	}
}
