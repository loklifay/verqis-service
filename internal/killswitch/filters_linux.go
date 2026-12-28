package killswitch

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"verqis-service/internal/addrlist"
	"verqis-service/internal/logging"
	"verqis-service/internal/retry"
	"verqis-service/internal/route"
)

// killSwitchSet holds the kill switch, found by name by any process: the strict mode
// outlives the service, nftables keeps a table until someone deletes it or the machine
// restarts. The unit starts before the network, so nothing passes before the set returns.
var killSwitchSet = &nftSet{name: "killswitch"}

// LinuxFilters is the kill switch as nftables rules of our own.
type LinuxFilters struct {
	// Tracker lets a set without a tunnel hold the chosen programs alone. Without it, or when it fails, the set holds the whole machine.
	Tracker ChosenTracker

	mutex      sync.Mutex
	networks   []netip.Prefix
	persistent bool

	// answering orders the answered destinations against a set going in or off, taken before mutex.
	answering sync.Mutex
	answered  answerBook
	closing   answerClosing

	// leaving: the sets stand without the service, which alone marks programs and forgets answers. Guarded by answering.
	leaving bool

	// pause waits between the attempts of [LinuxFilters.Outlive], nil sleeps.
	pause func(time.Duration)

	allowedDNS []string
	plan       Plan

	// programs is what [Installed.Programs] says of the set in place.
	programs int

	// composition is the set's digest as read back after it went in.
	composition string
}

func (f *LinuxFilters) Installed() Installed {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	rules := killSwitchSet.installed()
	return Installed{
		Filters:     rules,
		Session:     rules > 0 && !f.persistent,
		Persistent:  rules > 0 && f.persistent,
		Programs:    f.programs,
		Composition: f.composition,
	}
}

func (f *LinuxFilters) Standing() (Persisted, error) { return StandingFilters() }

func (f *LinuxFilters) SessionStanding() (Persisted, bool, error) {
	f.mutex.Lock()
	persistent := f.persistent
	f.mutex.Unlock()
	if persistent || killSwitchSet.installed() == 0 {
		return Persisted{}, false, nil
	}
	standing, err := killSwitchSet.read()
	return Persisted{Filters: standing.rules, Composition: standing.composition}, true, err
}

func (f *LinuxFilters) PermitNetworks(networks []netip.Prefix) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.networks = networks
}

var errLeaving = errors.New("the service is stopping")

// PermitAnswer lets out a destination a name answer routes past the tunnel, in
// the set standing and in every set after it.
func (f *LinuxFilters) PermitAnswer(destination netip.Prefix) error {
	f.answering.Lock()
	defer f.answering.Unlock()
	if f.leaving {
		return errLeaving
	}
	if _, held := f.answered[destination]; held {
		return nil
	}
	if killSwitchSet.installed() > 0 {
		if err := killSwitchSet.extend(rulesOf(answerPermits([]netip.Prefix{destination}))); err != nil {
			return err
		}
		f.readComposition()
	}
	if f.answered == nil {
		f.answered = answerBook{}
	}
	f.answered[destination] = struct{}{}
	return nil
}

// ForgetAnswers closes destinations whose routes came off.
func (f *LinuxFilters) ForgetAnswers(destinations []netip.Prefix) {
	f.answering.Lock()
	defer f.answering.Unlock()
	if f.answered.forget(destinations) {
		f.closing.close(&f.answering, f.relayAnswers)
	}
}

// RetainAnswers closes every destination [standing] does not name.
func (f *LinuxFilters) RetainAnswers(standing []netip.Prefix) {
	f.answering.Lock()
	defer f.answering.Unlock()
	if kept, dropped := retained(f.answered, standing); dropped {
		f.answered = kept
		f.closing.close(&f.answering, f.relayAnswers)
	}
}

// relayAnswers puts the set in again without what was forgotten: one batch
// replaces it, so what stays is never blocked in between.
func (f *LinuxFilters) relayAnswers() error {
	if killSwitchSet.installed() == 0 {
		return nil
	}
	f.mutex.Lock()
	plan, allowedDNS := f.plan, f.allowedDNS
	f.mutex.Unlock()
	return f.block(plan, allowedDNS)
}

func (f *LinuxFilters) Block(plan Plan, allowedDNS []string) error {
	f.answering.Lock()
	defer f.answering.Unlock()
	return f.block(plan, allowedDNS)
}

func (f *LinuxFilters) block(plan Plan, allowedDNS []string) error {
	f.mutex.Lock()
	networks := slices.Clone(f.networks)
	f.mutex.Unlock()
	answered := f.answered.sorted()

	if f.leaving {
		plan.Chosen = nil
	}
	// With a tunnel the session's policy marks the programs.
	if plan.TunnelLUID == 0 && (len(plan.Chosen) == 0 || !f.track(plan.Chosen)) {
		plan.Chosen = nil
		f.track(nil)
	}
	rules := rulesOf(slices.Concat(planFilters(plan, networks, addrlist.Parse(allowedDNS)), answerPermits(answered)))
	if plan.BesideDriver {
		rules = append(rules, markPermits(route.ExcludedMark, 0, weightPermitOwnService)...)
	}
	if err := killSwitchSet.install(rules); err != nil {
		return err
	}
	f.closing.settled()
	f.readComposition()

	f.mutex.Lock()
	f.persistent = plan.Persistent
	f.programs = heldPrograms(plan.Chosen, nil)
	f.plan = plan
	f.allowedDNS = slices.Clone(allowedDNS)
	f.mutex.Unlock()
	lifetime := "while the service runs"
	if plan.Persistent {
		lifetime = "that outlive the service"
	}
	logging.Printf("kill switch: %d rules %s, %d local prefixes and %d answered destinations let through",
		killSwitchSet.installed(), lifetime, len(networks), len(answered))
	return nil
}

// readComposition takes the digest of the set as it stands now.
func (f *LinuxFilters) readComposition() {
	composition := ""
	if installed, err := killSwitchSet.read(); err != nil {
		logging.Printf("kill switch: the set could not be read back, only its count is watched: %v", err)
	} else {
		composition = installed.composition
	}
	f.mutex.Lock()
	f.composition = composition
	f.mutex.Unlock()
}

// track answers whether the programs are marked now.
func (f *LinuxFilters) track(paths []string) bool {
	if f.Tracker == nil {
		return false
	}
	if err := f.Tracker.Track(paths); err != nil {
		logging.Printf("kill switch: the chosen programs cannot be told apart, the whole machine is held: %v", err)
		return false
	}
	return true
}

// outliveAttempts and outliveWait spend a second and a half of the stop at most.
const (
	outliveAttempts = 5
	outliveWait     = 100 * time.Millisecond
)

// Outlive widens a set narrowed to the chosen programs to the whole machine and
// closes the answered destinations before the service goes. A session still up
// comes down after this, and the set laid then must stand alone too.
func (f *LinuxFilters) Outlive() {
	f.answering.Lock()
	defer f.answering.Unlock()
	f.leaving = true
	f.mutex.Lock()
	plan, allowedDNS := f.plan, f.allowedDNS
	f.mutex.Unlock()
	narrowed := len(plan.Chosen) > 0
	answered := len(f.answered) > 0 || f.closing.owed
	f.answered = nil
	if killSwitchSet.installed() == 0 || !narrowed && !answered {
		return
	}
	pause := f.pause
	if pause == nil {
		pause = time.Sleep
	}
	// The next start is the only later attempt, and may never come.
	err := retry.Insist(outliveAttempts, outliveWait, pause, func() error { return f.block(plan, allowedDNS) })
	if err != nil {
		logging.Printf("kill switch: the set could not stay without the service: %v", err)
		return
	}
	if narrowed {
		logging.Printf("kill switch: the service is stopping, the strict set holds the whole machine")
	}
}

func (f *LinuxFilters) Release() error {
	f.answering.Lock()
	defer f.answering.Unlock()
	f.track(nil)
	if err := killSwitchSet.remove(); err != nil {
		return err
	}
	f.closing.settled()
	f.mutex.Lock()
	f.persistent = false
	f.plan = Plan{}
	f.programs = 0
	f.composition = ""
	f.mutex.Unlock()
	logging.Printf("kill switch: rules released")
	return nil
}

// StandingFilters counts the kill switch rules in place, whoever put them there.
func StandingFilters() (Persisted, error) {
	standing, err := killSwitchSet.read()
	if err != nil {
		return Persisted{}, err
	}
	return Persisted{Filters: standing.rules, Composition: standing.composition}, nil
}

type Removed struct {
	Filters  int
	BootTime int
}

func (r Removed) Total() int { return r.Filters + r.BootTime }

// ReleasePersistent takes the kill switch down without the service, for removing
// the product.
func ReleasePersistent() (Removed, error) {
	standing, err := killSwitchSet.standing()
	if err != nil {
		return Removed{}, err
	}
	if err := killSwitchSet.remove(); err != nil {
		return Removed{}, err
	}
	return Removed{Filters: standing}, nil
}
