package killswitch

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"golang.org/x/sys/windows"

	"verqis-service/internal/addrlist"
	"verqis-service/internal/flowcond"
	"verqis-service/internal/logging"
	"verqis-service/internal/splittunnel"
	"verqis-service/internal/wfp"
	"verqis-service/internal/winsvc"
)

// The IP protocol numbers WFP conditions name.
const (
	protocolTCP    = 6
	protocolUDP    = 17
	protocolICMPv6 = 58
)

// Fixed keys, so a process that did not install the strict set can find and remove
// it. Soft sets draw a sublayer of their own ([newSublayerKey]): WFP refuses a
// persistent filter in a sublayer a dynamic session created.
var (
	killSwitchProvider = windows.GUID{
		Data1: 0x1c9a4d3e,
		Data2: 0x7b52,
		Data3: 0x4e19,
		Data4: [8]byte{0x8f, 0x0a, 0x63, 0xd7, 0x11, 0x94, 0x2c, 0x5b},
	}
	persistentSublayer = windows.GUID{
		Data1: 0xe0b83f26,
		Data2: 0x4d71,
		Data3: 0x4a90,
		Data4: [8]byte{0xb2, 0x6c, 0x38, 0x5f, 0xa1, 0x0d, 0x77, 0xe4},
	}
)

// killSwitchLayers are asked one by one, since WFP enumerates filters per layer.
var killSwitchLayers = []windows.GUID{
	wfp.LayerAuthConnectV4,
	wfp.LayerAuthConnectV6,
	wfp.LayerAuthRecvAcceptV4,
	wfp.LayerAuthRecvAcceptV6,
}

const (
	engineName        = "Verqis kill switch"
	engineDescription = "Blocks traffic that is not inside the tunnel"

	sublayerDescription = "Blocks traffic outside the tunnel"

	providerName        = "Verqis-Kill-Switch"
	providerDescription = "The kill switch of the Verqis client"
)

// standing is which set is in place: a session set goes with its handle, a
// persistent one is deleted object by object.
type standing int

const (
	standingNothing standing = iota
	standingSession
	standingPersistent
)

// WindowsFilters is the kill switch as filters of our own. The soft set lives in a
// dynamic session and goes with the process, the strict set is persistent and comes
// off through [ReleasePersistent].
type WindowsFilters struct {
	// Tracker keeps what the chosen programs start inside the set while no tunnel stands.
	Tracker StandbyTracker

	mutex sync.Mutex

	// answering orders the answered destinations against a set going in or off, taken before mutex.
	answering sync.Mutex
	answered  answerBook
	answers   answerSet
	closing   answerClosing

	// rebuildAnswers, when set, stands in for [answerSet.rebuild].
	rebuildAnswers func(answered []netip.Prefix) error

	// engine is the soft mode's dynamic session, nil under the strict mode.
	engine *wfp.Engine

	// sublayer is the engine's own, or the driver's beside it. Keys tell the set's filters apart.
	sublayer windows.GUID
	keys     []windows.GUID

	standing standing

	filters int

	// networks stay reachable while everything else is blocked.
	networks []netip.Prefix

	// boot is the boot-time set as last written, an unchanged one is not rewritten.
	boot []blockFilter

	unnamed []string

	// programs is what [Installed.Programs] says of the set in place.
	programs int

	// tracked is what the tracker last took on to hold, a refusal is the set's shortfall.
	tracked []string

	// composition is the digest of the set this process put in.
	composition string

	// persistentOwed is a replaced strict set that would not come off, every soft install retries it.
	persistentOwed bool

	// releasePersistent, when set, stands in for [ReleasePersistent].
	releasePersistent func() (Removed, error)

	// guests, when set, stands in for the machine's.
	guests *guestWall
}

func (f *WindowsFilters) wall() *guestWall {
	if f.guests == nil {
		return &machineGuests
	}
	return f.guests
}

// StandbyTracker also answers whether what it was asked to hold still is, and
// puts each chosen folder's programs in its place.
type StandbyTracker interface {
	ChosenTracker
	Holds(paths []string) bool
	Programs(paths []string) []string
}

func (f *WindowsFilters) Installed() Installed {
	f.mutex.Lock()
	tracked := f.tracked
	f.mutex.Unlock()
	unheld := len(tracked) > 0 && f.Tracker != nil && !f.Tracker.Holds(tracked)

	f.mutex.Lock()
	defer f.mutex.Unlock()
	return Installed{
		Unheld:      unheld,
		Filters:     f.filters,
		Session:     f.engine != nil,
		Persistent:  f.standing == standingPersistent,
		BootTime:    len(f.boot),
		Unnamed:     slices.Clone(f.unnamed),
		Programs:    f.programs,
		Composition: f.composition,
	}
}

// Standing asks WFP: a freshly started service holds no count.
func (f *WindowsFilters) Standing() (Persisted, error) { return StandingFilters() }

// SessionStanding asks from a session of its own: the soft set's session is
// swapped and closed by the next set.
func (f *WindowsFilters) SessionStanding() (Persisted, bool, error) {
	f.mutex.Lock()
	sublayer, keys := f.sublayer, f.keys
	owned := f.engine != nil && len(keys) > 0
	f.mutex.Unlock()
	if !owned {
		return Persisted{}, false, nil
	}
	engine, err := wfp.Open(engineName, engineDescription, false)
	if err != nil {
		return Persisted{}, true, err
	}
	defer engine.Close()
	found, composition, err := engine.SurveyFiltersKeyed(sublayer, keys, wfp.Live, killSwitchLayers...)
	if err != nil {
		return Persisted{}, true, err
	}
	return Persisted{Filters: found, Composition: composition.Digest()}, true, nil
}

// PermitNetworks names the prefixes the filters let out, empty blocks everything outside the tunnel.
func (f *WindowsFilters) PermitNetworks(networks []netip.Prefix) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.networks = networks
}

// PermitAnswer lets out a destination a name answer routes past the tunnel, in
// the set standing and in every set after it.
func (f *WindowsFilters) PermitAnswer(destination netip.Prefix) error {
	f.answering.Lock()
	defer f.answering.Unlock()
	if _, held := f.answered[destination]; held {
		return nil
	}
	if f.answered == nil {
		f.answered = answerBook{}
	}
	f.answered[destination] = struct{}{}
	if err := f.answers.add(destination, f.answered); err != nil {
		delete(f.answered, destination)
		return err
	}
	return nil
}

// ForgetAnswers closes destinations whose routes came off.
func (f *WindowsFilters) ForgetAnswers(destinations []netip.Prefix) {
	f.answering.Lock()
	defer f.answering.Unlock()
	if f.answered.forget(destinations) {
		f.closing.close(&f.answering, f.relayAnswers)
	}
}

// RetainAnswers closes every destination [standing] does not name.
func (f *WindowsFilters) RetainAnswers(standing []netip.Prefix) {
	f.answering.Lock()
	defer f.answering.Unlock()
	if kept, dropped := retained(f.answered, standing); dropped {
		f.answered = kept
		f.closing.close(&f.answering, f.relayAnswers)
	}
}

func (f *WindowsFilters) relayAnswers() error {
	rebuild := f.rebuildAnswers
	if rebuild == nil {
		rebuild = f.answers.rebuild
	}
	return rebuild(f.answered.sorted())
}

// settleAnswers gives the answered destinations a session of their own in
// [sublayer], beside a persistent set. One already there carries over, unless it
// still lets out what was forgotten.
func (f *WindowsFilters) settleAnswers(sublayer windows.GUID, answered []netip.Prefix) {
	if f.answers.running() && f.answers.owned && f.answers.sublayer == sublayer && !f.closing.owed {
		return
	}
	var keys []windows.GUID
	engine, err := openDynamicSet(engineName, "Lets out what name answers route past the tunnel", nil,
		func(engine *wfp.Engine, _ *wfp.AppID) (err error) {
			keys, err = addKeyed(engine, answerPermits(answered), nil, lifetime{sublayer: sublayer}, true)
			return err
		})
	f.closing.settled()
	if err != nil {
		f.answers.drop()
		logging.Printf("kill switch: %d answered destinations stay blocked: %v", len(answered), err)
		return
	}
	f.answers.adopt(engine, true, sublayer, keys)
}

func (f *WindowsFilters) Block(plan Plan, allowedDNS []string) error {
	f.answering.Lock()
	defer f.answering.Unlock()
	answered := f.answered.sorted()

	f.mutex.Lock()
	networks := slices.Clone(f.networks)
	f.mutex.Unlock()

	// Before the driver names the programs, which may leave none.
	guests := plan.closesGuests()

	// A tunnel carries what they start by its routes.
	var unheld error
	if plan.TunnelLUID == 0 {
		unheld = f.track(plan.Chosen)
	} else if err := f.track(nil); err != nil {
		logging.Printf("kill switch: the chosen programs' hold did not end: %v", err)
	}
	if f.Tracker != nil && len(plan.Chosen) > 0 {
		plan.Chosen = f.Tracker.Programs(plan.Chosen)
	}

	resolvers := addrlist.Parse(allowedDNS)
	wanted := planFilters(plan, networks, resolvers)

	unnamed := unnamedApplications(wanted)
	f.mutex.Lock()
	f.unnamed = unnamed
	f.mutex.Unlock()

	if plan.BesideDriver {
		if err := splittunnel.EnsureSublayers(); err != nil {
			return err
		}
	}
	var err error
	if plan.Persistent {
		err = f.blockPastThisProcess(wanted, plan, resolvers, len(networks), answered)
	} else {
		err = f.blockWhileThisProcessLives(wanted, len(networks), plan.BesideDriver, answered)
	}
	var incomplete *IncompleteError
	if err == nil || errors.As(err, &incomplete) {
		f.mutex.Lock()
		f.programs = heldPrograms(plan.Chosen, unnamed)
		f.mutex.Unlock()
		f.wall().want(guests)
	}
	if err == nil && unheld != nil {
		return &IncompleteError{Shortfall: childrenShortfall(unheld), Err: unheld}
	}
	return err
}

// childrenShortfall tells a driver nobody can use for now from one that may
// take the list on another try.
func childrenShortfall(err error) Shortfall {
	if errors.Is(err, splittunnel.ErrNotInstalled) || errors.Is(err, splittunnel.ErrTaken) {
		return ShortfallNoDriver
	}
	return ShortfallChildren
}

// installDynamicSet opens a dynamic session and adds one sublayer and whatever
// [add] asks for in one transaction, closing the engine on failure. The
// identity is this executable, which the tunnel child shares.
func installDynamicSet(
	name, description string,
	sublayer wfp.Sublayer,
	add func(engine *wfp.Engine, application *wfp.AppID) error,
) (*wfp.Engine, error) {
	return openDynamicSet(name, description, &sublayer, add)
}

// installBesideDriver is [installDynamicSet] into a sublayer of the split tunnel
// driver, which it does not own and does not create.
func installBesideDriver(
	name, description string,
	add func(engine *wfp.Engine, application *wfp.AppID) error,
) (*wfp.Engine, error) {
	return openDynamicSet(name, description, nil, add)
}

func openDynamicSet(
	name, description string,
	sublayer *wfp.Sublayer,
	add func(engine *wfp.Engine, application *wfp.AppID) error,
) (*wfp.Engine, error) {
	engine, err := wfp.Open(name, description, true)
	if err != nil {
		return nil, err
	}

	application, err := wfp.CurrentApplicationID()
	if err != nil {
		engine.Close()
		return nil, err
	}
	defer application.Free()

	if err = engine.InTransaction(func() error {
		if sublayer != nil {
			if err := engine.AddSublayer(*sublayer); err != nil {
				return err
			}
		}
		return add(engine, application)
	}); err != nil {
		engine.Close()
		return nil, err
	}
	return engine, nil
}

// newSublayerKey draws a fresh sublayer per soft set: the new session is
// written while the previous one is still open, and WFP refuses a filter in
// another session's sublayer ([wfp.ErrWrongSession]).
func newSublayerKey() (windows.GUID, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return windows.GUID{}, fmt.Errorf("no sublayer key: %w", err)
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	return windows.GUID{
		Data1: binary.BigEndian.Uint32(raw[0:4]),
		Data2: binary.BigEndian.Uint16(raw[4:6]),
		Data3: binary.BigEndian.Uint16(raw[6:8]),
		Data4: [8]byte(raw[8:16]),
	}, nil
}

// blockWhileThisProcessLives is the soft mode: filters in a dynamic session, in a
// sublayer of their own or beside the split tunnel driver. The answered
// destinations go in with them, apart from the keys the set is checked by.
func (f *WindowsFilters) blockWhileThisProcessLives(
	plan []blockFilter, permitted int, besideDriver bool, answered []netip.Prefix,
) error {
	var engine *wfp.Engine
	sublayer := splittunnel.BaselineSublayer
	var keys, answerKeys []windows.GUID
	var composed wfp.Composition
	add := func(engine *wfp.Engine, application *wfp.AppID) (err error) {
		composed = wfp.Composition{}
		keys, err = addKeyed(engine, plan, application, lifetime{sublayer: sublayer, composed: &composed}, true)
		if err != nil {
			return err
		}
		answerKeys, err = addKeyed(engine, answerPermits(answered), nil, lifetime{sublayer: sublayer}, true)
		return err
	}
	var err error
	if besideDriver {
		engine, err = installBesideDriver(engineName, engineDescription, add)
	} else {
		if sublayer, err = newSublayerKey(); err != nil {
			return err
		}
		engine, err = installDynamicSet(engineName, engineDescription, wfp.Sublayer{
			Key:         sublayer,
			Name:        "Verqis-Kill-Switch-Sublayer",
			Description: sublayerDescription,
		}, add)
	}
	if err != nil {
		return err
	}

	f.mutex.Lock()
	previous := f.engine
	was := f.standing
	f.engine = engine
	f.sublayer = sublayer
	f.keys = keys
	f.standing = standingSession
	f.composition = composed.Digest()
	f.filters = len(keys)
	f.mutex.Unlock()
	f.answers.adopt(engine, false, sublayer, answerKeys)
	f.closing.settled()
	previous.Close()

	logging.Printf("kill switch: %d filters, %d local prefixes and %d answered destinations let through",
		len(plan), permitted, len(answered))

	return f.dropReplaced(was)
}

// dropReplaced takes down the strict set a soft one replaced, after the new one is in:
// over-blocking for an instant, never a leak. A refusal fails the install, so the retry returns here.
func (f *WindowsFilters) dropReplaced(was standing) error {
	f.mutex.Lock()
	owed := was == standingPersistent || f.persistentOwed
	f.mutex.Unlock()
	if !owed {
		return nil
	}
	if err := f.dropPersistent(); err != nil {
		return fmt.Errorf("the strict set being replaced: %w", err)
	}
	return nil
}

// blockPastThisProcess is the strict mode: a provider, a persistent sublayer and filters
// that stay until something takes them off. Beside the driver the sublayer is the driver's,
// made persistent by [splittunnel.EnsureSublayers], else the set lasts as long as the service.
func (f *WindowsFilters) blockPastThisProcess(
	plan []blockFilter, wanted Plan, resolvers []netip.Addr, permitted int, answered []netip.Prefix,
) error {
	engine, err := wfp.Open(engineName, engineDescription, false)
	if err != nil {
		return err
	}
	defer engine.Close()

	sublayer := persistentSublayer
	if wanted.BesideDriver {
		persistent, err := engine.SublayerPersistent(splittunnel.BaselineSublayer)
		if err != nil {
			return err
		}
		if !persistent {
			logging.Printf("kill switch: the split tunnel sublayer is not persistent, " +
				"so the strict filters beside the driver go with the service")
			if err := f.blockWhileThisProcessLives(plan, permitted, true, answered); err != nil {
				return err
			}
			return &IncompleteError{Shortfall: ShortfallService}
		}
		sublayer = splittunnel.BaselineSublayer
	}

	application, err := wfp.CurrentApplicationID()
	if err != nil {
		return err
	}
	defer application.Free()

	// Naming the service lets BFE disable the persistent objects once the product is removed.
	if err = engine.AddProvider(wfp.Provider{
		Key:         killSwitchProvider,
		Name:        providerName,
		Description: providerDescription,
		ServiceName: winsvc.ManagerName,
		Persistent:  true,
	}); err != nil {
		return err
	}

	var composed wfp.Composition
	err = engine.InTransaction(func() error {
		if err := engine.AddSublayer(wfp.Sublayer{
			Key:         persistentSublayer,
			Name:        "Verqis-Kill-Switch-Persistent-Sublayer",
			Description: sublayerDescription,
			Provider:    &killSwitchProvider,
			Persistent:  true,
		}); err != nil {
			return err
		}
		// Delete and add in one transaction, which WFP makes atomic.
		if _, err := deleteStandingSets(engine, wfp.Live); err != nil {
			return err
		}
		composed = wfp.Composition{}
		return addAll(engine, plan, application, lifetime{
			sublayer:   sublayer,
			provider:   &killSwitchProvider,
			persistent: true,
			composed:   &composed,
		})
	})
	if err != nil {
		return err
	}

	f.mutex.Lock()
	previous := f.engine
	f.engine = nil
	f.standing = standingPersistent
	f.persistentOwed = false
	f.filters = len(plan)
	f.composition = composed.Digest()
	f.mutex.Unlock()
	f.settleAnswers(sublayer, answered)
	previous.Close()

	logging.Printf("kill switch: %d filters that outlive this process, %d local prefixes and %d answered destinations let through",
		len(plan), permitted, len(answered))

	// A refused boot-time set must not take down the standing one.
	if err := f.settleBootTime(engine, application, resolvers, wanted.Chosen); err != nil {
		return &IncompleteError{Shortfall: ShortfallBootTime, Err: err}
	}
	return nil
}

// deleteStandingSets removes the strict set wherever it stands: its own
// sublayer, and ours alone in the driver's, which the driver fills too. By the
// provider in both, as the answered destinations share the sublayer and have none.
func deleteStandingSets(engine *wfp.Engine, scope wfp.Scope) (int, error) {
	own, err := engine.DeleteFiltersOf(persistentSublayer, &killSwitchProvider, scope, killSwitchLayers...)
	if err != nil {
		return own, err
	}
	beside, err := engine.DeleteFiltersOf(
		splittunnel.BaselineSublayer, &killSwitchProvider, scope, killSwitchLayers...)
	return own + beside, err
}

// settleBootTime writes the set acting between TCP/IP start and BFE, which
// persistent filters do not cover: the strict plan with no tunnel and no
// networks, held to the chosen programs when an including list names them.
func (f *WindowsFilters) settleBootTime(
	engine *wfp.Engine, application *wfp.AppID, resolvers []netip.Addr, chosen []string,
) error {
	plan := planFilters(Plan{Chosen: chosen}, nil, resolvers)

	f.mutex.Lock()
	unchanged := slices.EqualFunc(f.boot, plan, sameFilter)
	f.mutex.Unlock()
	// The plan in memory says what was written, not what still stands.
	if unchanged {
		standing, err := countBootTime(engine)
		if err == nil && standing >= len(plan) {
			return nil
		}
	}

	err := engine.InTransaction(func() error {
		if _, err := engine.DeleteFiltersIn(
			persistentSublayer, wfp.BootTime, killSwitchLayers...); err != nil {
			return err
		}
		return addAll(engine, plan, application, lifetime{
			sublayer: persistentSublayer,
			provider: &killSwitchProvider,
			bootTime: true,
		})
	})
	if err != nil {
		return err
	}

	f.mutex.Lock()
	f.boot = plan
	f.mutex.Unlock()
	logging.Printf("kill switch: %d boot-time filters act until BFE is up", len(plan))
	return nil
}

func countBootTime(engine *wfp.Engine) (int, error) {
	own, err := engine.CountFiltersIn(persistentSublayer, wfp.BootTime, killSwitchLayers...)
	if err != nil {
		return 0, err
	}
	beside, err := engine.CountFiltersOf(
		splittunnel.BaselineSublayer, &killSwitchProvider, wfp.BootTime, killSwitchLayers...)
	return own + beside, err
}

// Release takes down whichever set is in place, a persistent one even if another
// process installed it.
func (f *WindowsFilters) Release() error {
	f.answering.Lock()
	defer f.answering.Unlock()
	f.wall().want(false)
	f.answers.drop()
	f.closing.settled()
	if err := f.track(nil); err != nil {
		logging.Printf("kill switch: the chosen programs' hold did not end: %v", err)
	}
	f.mutex.Lock()
	engine := f.engine
	was := f.standing
	owed := f.persistentOwed
	f.engine = nil
	f.standing = standingNothing
	f.composition = ""
	f.filters = 0
	f.unnamed = nil
	f.programs = 0
	f.mutex.Unlock()

	if engine != nil {
		engine.Close()
	}
	if was == standingSession && !owed {
		logging.Printf("kill switch: filters released")
		return nil
	}
	return f.dropPersistent()
}

func (f *WindowsFilters) track(paths []string) error {
	if f.Tracker == nil {
		return nil
	}
	err := f.Tracker.Track(paths)
	f.mutex.Lock()
	f.tracked = nil
	if err == nil {
		f.tracked = slices.Clone(paths)
	}
	f.mutex.Unlock()
	return err
}

func (f *WindowsFilters) dropPersistent() error {
	f.mutex.Lock()
	f.boot = nil
	release := f.releasePersistent
	f.mutex.Unlock()
	if release == nil {
		release = ReleasePersistent
	}

	removed, err := release()
	f.mutex.Lock()
	f.persistentOwed = err != nil
	f.mutex.Unlock()
	if err != nil {
		return fmt.Errorf("the persistent filters: %w", err)
	}
	logging.Printf("kill switch: %d filters and %d boot-time filters released",
		removed.Filters, removed.BootTime)
	return nil
}

// StandingFilters counts what WFP holds for the strict mode, whoever put it
// there, in three passes: standing, enforcing and boot-time. Enumerating needs
// elevation.
func StandingFilters() (Persisted, error) {
	engine, err := wfp.Open(engineName, engineDescription, false)
	if err != nil {
		return Persisted{}, err
	}
	defer engine.Close()

	var standing Persisted
	var enforcing int
	for _, count := range []struct {
		scope wfp.Scope
		into  *int
	}{
		{wfp.Live, &standing.Filters},
		{wfp.Enforcing, &enforcing},
		{wfp.BootTime, &standing.BootTime},
	} {
		found, composition, err := engine.SurveyFiltersOf(persistentSublayer, &killSwitchProvider, count.scope, killSwitchLayers...)
		if err != nil {
			return Persisted{}, err
		}
		beside, besideComposition, err := engine.SurveyFiltersOf(
			splittunnel.BaselineSublayer, &killSwitchProvider, count.scope, killSwitchLayers...)
		if err != nil {
			return Persisted{}, err
		}
		*count.into = found + beside
		if count.scope == wfp.Live {
			composition.Add(besideComposition)
			standing.Composition = composition.Digest()
			unconditional, conditional := composition.Blocks()
			standing.Reach = reachOf(standing.Filters, unconditional, conditional)
		}
	}
	standing.Disabled = standing.Filters - enforcing
	return standing, nil
}

type Removed struct {
	Filters  int
	BootTime int
}

func (r Removed) Total() int { return r.Filters + r.BootTime }

// ReleasePersistent takes down everything the strict mode leaves behind, the
// filters in one transaction. The sublayer and provider go after and may fail:
// they decide nothing alone.
func ReleasePersistent() (Removed, error) {
	engine, err := wfp.Open(engineName, engineDescription, false)
	if err != nil {
		return Removed{}, err
	}
	defer engine.Close()

	var removed Removed
	err = engine.InTransaction(func() error {
		live, err := deleteStandingSets(engine, wfp.Live)
		if err != nil {
			return err
		}
		boot, err := engine.DeleteFiltersIn(persistentSublayer, wfp.BootTime, killSwitchLayers...)
		if err != nil {
			return err
		}
		removed = Removed{Filters: live, BootTime: boot}
		return nil
	})
	if err != nil {
		return Removed{}, err
	}

	if err := engine.InTransaction(func() error {
		if err := engine.DeleteSublayer(persistentSublayer); err != nil {
			return err
		}
		return engine.DeleteProvider(killSwitchProvider)
	}); err != nil {
		logging.Printf("kill switch: the filters are gone, the sublayer stayed: %v", err)
	}
	return removed, nil
}

// lifetime is what a set of filters shares: sublayer, provider and lifetime flags.
type lifetime struct {
	sublayer   windows.GUID
	provider   *windows.GUID
	persistent bool
	bootTime   bool

	// composed, when set, gathers what the filters added decide.
	composed *wfp.Composition

	// named, when set, counts the programs the filters could name.
	named *int
}

func addAll(engine *wfp.Engine, plan []blockFilter, application *wfp.AppID, life lifetime) error {
	_, err := addKeyed(engine, plan, application, life, false)
	return err
}

// addKeyed is [addAll] answering the keys of the filters it added when [keyed].
func addKeyed(
	engine *wfp.Engine, plan []blockFilter, application *wfp.AppID, life lifetime, keyed bool,
) ([]windows.GUID, error) {
	var keys []windows.GUID
	chosen := chosenApplications(plan)
	defer chosen.free()
	if life.named != nil {
		*life.named = chosen.named()
	}

	asked, held := 0, 0
	for _, planned := range plan {
		identities := chosen.of(planned)
		if namesPrograms(planned) {
			if !planned.Permit {
				asked++
			}
			// A filter with its programs gone would act for the whole machine.
			if len(identities) == 0 {
				continue
			}
			if !planned.Permit {
				held++
			}
		}
		filter := blockFilterFor(planned, application, identities)
		filter.Sublayer = life.sublayer
		filter.Provider = life.provider
		filter.Persistent = life.persistent
		filter.BootTime = life.bootTime
		if keyed {
			key, err := windows.GenerateGUID()
			if err != nil {
				return keys, err
			}
			filter.Key = key
		}
		if err := engine.AddFilter(filter); err != nil {
			return keys, err
		}
		if life.composed != nil {
			life.composed.Add(wfp.ComposedOf(filter))
		}
		if keyed {
			keys = append(keys, filter.Key)
		}
	}
	// Permits alone would read as blocking while holding nothing.
	if asked > 0 && held == 0 {
		return keys, errNoChosenProgram
	}
	return keys, nil
}

var errNoChosenProgram = errors.New("none of the chosen programs could be named")

// unnamedApplications are the chosen paths WFP has no identity for: the same
// question [chosenApplications] asks, put before the set goes in.
func unnamedApplications(plan []blockFilter) []string {
	var unnamed []string
	seen := map[string]bool{}
	for _, planned := range plan {
		if planned.Match != matchChosen {
			continue
		}
		for _, path := range planned.Applications {
			if seen[path] {
				continue
			}
			seen[path] = true
			identity, err := chosenApplicationID(path)
			if err != nil {
				unnamed = append(unnamed, path)
				continue
			}
			identity.Free()
		}
	}
	return unnamed
}

// chosenApplicationID names a program on a share from its path: this service may
// not read the share, and an absent server would hold the set for its timeout.
func chosenApplicationID(path string) (*wfp.AppID, error) {
	if device, shared := splittunnel.SharedDevicePath(path); shared {
		return wfp.DeviceApplicationID(device)
	}
	return wfp.ApplicationIDOf(path)
}

// applicationIDs are the chosen programs' identities, made once per set.
type applicationIDs map[string]*wfp.AppID

// namesPrograms: the filter holds to programs, chosen or blocked.
func namesPrograms(planned blockFilter) bool {
	return planned.Match == matchChosen || len(planned.Blocked) > 0
}

func programsOf(planned blockFilter) []string {
	return slices.Concat(planned.Applications, planned.Blocked)
}

// chosenApplications names every path a filter holding to programs lists. A path WFP
// cannot name is left out with one log line.
func chosenApplications(plan []blockFilter) applicationIDs {
	identities := applicationIDs{}
	unnamed := 0
	for _, planned := range plan {
		if !namesPrograms(planned) {
			continue
		}
		for _, path := range programsOf(planned) {
			if _, done := identities[path]; done {
				continue
			}
			identity, err := chosenApplicationID(path)
			if err != nil {
				unnamed++
			}
			identities[path] = identity
		}
	}
	if unnamed > 0 {
		logging.Printf("filters: %d programs could not be named and are left out", unnamed)
	}
	return identities
}

func (a applicationIDs) of(planned blockFilter) []*wfp.AppID {
	var found []*wfp.AppID
	for _, path := range programsOf(planned) {
		if identity := a[path]; identity != nil {
			found = append(found, identity)
		}
	}
	return found
}

func (a applicationIDs) named() int {
	named := 0
	for _, identity := range a {
		if identity != nil {
			named++
		}
	}
	return named
}

func (a applicationIDs) free() {
	for _, identity := range a {
		identity.Free()
	}
}

// remotePrefixes puts every prefix on one field, which WFP ORs.
func remotePrefixes(networks []netip.Prefix) []wfp.Condition {
	conditions := make([]wfp.Condition, 0, len(networks))
	for _, network := range networks {
		conditions = append(conditions, wfp.RemotePrefix(network))
	}
	return conditions
}

// heldFlows are the protocols and remote ports of [when], each field ORed within itself.
func heldFlows(when flowcond.Condition) []wfp.Condition {
	var conditions []wfp.Condition
	for _, protocol := range when.Protocols() {
		conditions = append(conditions, wfp.Protocol(protocol))
	}
	for _, span := range when.Ranges() {
		if span.From == span.To {
			conditions = append(conditions, wfp.RemotePort(span.From))
		} else {
			conditions = append(conditions, wfp.RemotePortRange(span.From, span.To))
		}
	}
	return conditions
}

// blockFilterFor turns one planned filter into the WFP one. [addAll] fills in where
// it sits and how long it lasts.
func blockFilterFor(planned blockFilter, application *wfp.AppID, chosen []*wfp.AppID) wfp.Filter {
	var conditions []wfp.Condition
	switch planned.Match {
	case matchOwnService:
		conditions = []wfp.Condition{wfp.ApplicationID(application)}
	case matchChosen:
		for _, identity := range chosen {
			conditions = append(conditions, wfp.ApplicationID(identity))
		}
	case matchLocalTraffic:
		conditions = []wfp.Condition{wfp.Loopback()}
	case matchTunnel:
		conditions = []wfp.Condition{wfp.LocalInterface(planned.Tunnel)}
	case matchContainers:
		conditions = []wfp.Condition{wfp.OtherCompartment()}
	case matchNetwork:
		conditions = remotePrefixes(planned.Networks)
	case matchHeldNetwork:
		conditions = append(remotePrefixes(planned.Networks), heldFlows(planned.When)...)
	case matchDHCP:
		conditions = []wfp.Condition{
			wfp.Protocol(protocolUDP),
			wfp.LocalPort(dhcpClientPort),
			wfp.RemotePort(dhcpServerPort),
		}
	case matchDHCPServer:
		conditions = []wfp.Condition{
			wfp.Protocol(protocolUDP),
			wfp.LocalPort(dhcpServerPort),
			wfp.RemotePort(dhcpClientPort),
		}
	case matchResolver:
		// 53 or 853, over TCP or UDP: an exception names the resolver.
		conditions = []wfp.Condition{
			wfp.RemoteAddress(planned.Resolver),
			wfp.RemotePort(dnsPort),
			wfp.RemotePort(dnsOverTLSPort),
			wfp.Protocol(protocolUDP),
			wfp.Protocol(protocolTCP),
		}
	case matchNDP:
		conditions = []wfp.Condition{
			wfp.Protocol(protocolICMPv6),
			wfp.ICMPType(planned.ICMPType),
			wfp.ICMPCode(0),
		}
		conditions = append(conditions, remotePrefixes(planned.Networks)...)
	case matchDHCPv6:
		conditions = []wfp.Condition{
			wfp.Protocol(protocolUDP),
			wfp.LocalPrefix(linkLocalV6),
			wfp.LocalPort(dhcpV6ClientPort),
			wfp.RemotePort(dhcpV6ServerPort),
		}
		if planned.Inbound {
			conditions = append(conditions, wfp.RemotePrefix(linkLocalV6))
		} else {
			conditions = append(conditions,
				wfp.RemoteAddress(dhcpV6LinkLocal),
				wfp.RemoteAddress(dhcpV6SiteLocal),
			)
		}
	case matchLocalPorts:
		conditions = []wfp.Condition{wfp.Protocol(protocolTCP)}
		for _, port := range planned.Ports {
			conditions = append(conditions, wfp.LocalPort(port))
		}
	case matchDiscovery:
		conditions = []wfp.Condition{
			wfp.LocalInterface(planned.Tunnel),
			wfp.Protocol(protocolUDP),
		}
		conditions = append(conditions, remotePrefixes(planned.Networks)...)
	case matchEverything:
	}
	if len(planned.Blocked) > 0 {
		for _, identity := range chosen {
			conditions = append(conditions, wfp.ApplicationID(identity))
		}
	}

	return wfp.Filter{
		Name:       planned.Name,
		Layer:      layerFor(planned),
		Weight:     planned.Weight,
		Permit:     planned.Permit,
		Conditions: conditions,
	}
}

func layerFor(planned blockFilter) windows.GUID {
	switch {
	case planned.Family == familyV6 && planned.Inbound:
		return wfp.LayerAuthRecvAcceptV6
	case planned.Family == familyV6:
		return wfp.LayerAuthConnectV6
	case planned.Inbound:
		return wfp.LayerAuthRecvAcceptV4
	default:
		return wfp.LayerAuthConnectV4
	}
}
