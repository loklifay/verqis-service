package splittunnel

import (
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type fakeDriver struct {
	state    State
	stateErr error

	// refusals is how many clears are refused before one goes through.
	refusals int
	clears   int

	registered          []Addresses
	refusesApplications bool
}

func (d *fakeDriver) State() (State, error)             { return d.state, d.stateErr }
func (d *fakeDriver) Reset() error                      { return nil }
func (d *fakeDriver) initialize() error                 { return nil }
func (d *fakeDriver) RegisterProcesses([]Process) error { return nil }
func (d *fakeDriver) RegisterAddresses(addresses Addresses) error {
	d.registered = append(d.registered, addresses)
	return nil
}

func (d *fakeDriver) SetApplications([]string) error {
	if d.refusesApplications {
		return errors.New("the driver said no")
	}
	return nil
}

func (d *fakeDriver) SplitsProcess(uint32) (bool, error) { return false, nil }
func (d *fakeDriver) Close() error                       { return nil }

func (d *fakeDriver) ClearConfiguration() error {
	d.clears++
	if d.refusals > 0 {
		d.refusals--
		return errors.New("the driver said no")
	}
	d.state = StateReady
	return nil
}

func TestARefusedClearIsTriedAgainAndKeepsThePolicySaid(t *testing.T) {
	driver := &fakeDriver{state: StateRunning, refusals: 1}
	manager := &Manager{driver: driver, applied: true}
	laterClears(manager)

	manager.Clear()

	if !manager.activeLocked() {
		t.Error("the policy is still in the driver and the status says it is not")
	}

	manager.Clear()

	if driver.clears != 2 {
		t.Errorf("cleared %d times, want the refused clear tried again", driver.clears)
	}
	if manager.activeLocked() {
		t.Error("cleared, and the status still says a policy is in")
	}
}

func TestAListTakenAndNeverConfirmedIsCleared(t *testing.T) {
	driver := &fakeDriver{state: StateRunning, stateErr: errors.New("the device is gone"), refusals: 1}
	manager := &Manager{driver: driver, session: true}
	attempts := laterClears(manager)
	if _, err := manager.configureLocked(addressesAfter, []string{`C:\Windows\notepad.exe`}); err == nil {
		t.Fatal("a list nobody saw in force was taken for accepted")
	}
	if manager.applied {
		t.Error("a list nobody saw in force is said to be in")
	}

	manager.Clear()
	if driver.clears != 1 || len(*attempts) != 1 {
		t.Fatalf("%d clears and %d retries, want the list cleared and the refusal tried again", driver.clears, len(*attempts))
	}
	(*attempts)[0]()
	manager.Clear()

	if driver.clears != 2 {
		t.Errorf("cleared %d times, want the retry to be the last", driver.clears)
	}
}

func TestAnUnansweredListIsClearedWithTheSession(t *testing.T) {
	driver := &fakeDriver{state: StateRunning, refusesApplications: true, refusals: 1}
	manager := &Manager{driver: driver, session: true}
	if _, err := manager.configureLocked(addressesAfter, []string{`C:\Windows\notepad.exe`}); err == nil {
		t.Fatal("a refused list was taken for accepted")
	}

	manager.Clear()
	manager.Clear()

	if driver.clears != 2 {
		t.Errorf("cleared %d times, want once for the refusal and once with the session", driver.clears)
	}
}

// laterClears collects the retries a manager schedules, for a test to run.
func laterClears(manager *Manager) *[]func() {
	attempts := &[]func(){}
	manager.clearing.Schedule = func(_ time.Duration, attempt func()) {
		*attempts = append(*attempts, attempt)
	}
	return attempts
}

// The tunnel is down by the time a clear is refused, and no next clear may
// come before the next session.
func TestARefusedClearIsTriedAgainByItself(t *testing.T) {
	driver := &fakeDriver{state: StateRunning, refusals: 1}
	manager := &Manager{driver: driver, applied: true}
	attempts := laterClears(manager)

	manager.Clear()
	if len(*attempts) != 1 {
		t.Fatalf("%d retries scheduled, want one", len(*attempts))
	}
	(*attempts)[0]()

	if driver.clears != 2 || manager.applied {
		t.Errorf("cleared %d times, policy said in %v; want the retry to clear it", driver.clears, manager.applied)
	}
	if len(*attempts) != 1 {
		t.Errorf("%d retries scheduled after a clear went through", len(*attempts))
	}
}

func TestClearsRefusedWhileARetryWaitsDoNotPutTheNextOneOff(t *testing.T) {
	driver := &fakeDriver{state: StateRunning, refusals: 4}
	manager := &Manager{driver: driver, applied: true}
	var waits []time.Duration
	var attempt func()
	manager.clearing.Schedule = func(wait time.Duration, again func()) {
		waits, attempt = append(waits, wait), again
	}

	for range 3 {
		manager.Clear()
	}
	attempt()

	if want := []time.Duration{firstClearRetry, 2 * firstClearRetry}; !slices.Equal(waits, want) {
		t.Errorf("the retries waited %v, want %v", waits, want)
	}
}

func TestARetriedClearLeavesThePolicyOfTheNextSession(t *testing.T) {
	driver := &fakeDriver{state: StateRunning, refusals: 1}
	manager := &Manager{driver: driver, applied: true}
	attempts := laterClears(manager)
	manager.Clear()

	manager.session = true
	(*attempts)[0]()

	if driver.clears != 1 || !manager.applied {
		t.Errorf("cleared %d times, policy said in %v; the next session's policy was taken", driver.clears, manager.applied)
	}
}

func TestARetriedClearOfADriverAlreadyPassiveClearsNothing(t *testing.T) {
	driver := &fakeDriver{state: StateRunning, refusals: 1}
	manager := &Manager{driver: driver, applied: true}
	attempts := laterClears(manager)
	manager.Clear()

	driver.state = StateReady
	(*attempts)[0]()

	if driver.clears != 1 || manager.applied {
		t.Errorf("cleared %d times, policy said in %v", driver.clears, manager.applied)
	}
}

func TestADriverThatLostItsPolicyIsNotActive(t *testing.T) {
	manager := &Manager{driver: &fakeDriver{state: StateReady}, applied: true}

	if manager.activeLocked() {
		t.Error("the driver holds no policy and the status says it does")
	}
	if manager.applied {
		t.Error("the flag outlived the policy it stands for")
	}
}

func TestALossIsToldToTheSessionAfterAStatusReadSawIt(t *testing.T) {
	driver := &fakeDriver{state: StateReady}
	manager := &Manager{driver: driver, applied: true}

	manager.mutex.Lock()
	manager.activeLocked()
	manager.mutex.Unlock()

	if !manager.Lost() {
		t.Error("a status read swallowed the loss")
	}
	manager.Clear()
	if manager.Lost() {
		t.Error("a clear did not forget the loss")
	}
}

func TestAPolicyStillInIsNotLost(t *testing.T) {
	manager := &Manager{driver: &fakeDriver{state: StateRunning}, applied: true}

	if manager.Lost() {
		t.Error("a running policy reads as lost")
	}
}

// A driver that cannot be asked holds nothing anyone can vouch for: a few
// reads in a row and the session hears of it, a single one is let pass.
func TestADriverThatCannotBeAskedIsToldToTheSession(t *testing.T) {
	gone := errors.New("the device is gone")
	driver := &fakeDriver{state: StateRunning, stateErr: gone}
	manager := &Manager{driver: driver, applied: true}

	for range unreadableReads - 1 {
		if manager.Lost() {
			t.Fatal("fewer failed reads than the limit were taken for a loss")
		}
	}
	driver.stateErr = nil
	manager.Lost()
	driver.stateErr = gone
	if manager.Lost() {
		t.Fatal("a read that came back did not start the count again")
	}
	for range unreadableReads - 2 {
		manager.Lost()
	}

	if !manager.Lost() {
		t.Errorf("%d reads in a row failed and the session was not told", unreadableReads)
	}
	if !manager.applied {
		t.Error("a policy nobody could clear is no longer said to be in")
	}
}

// A session's policy comes first: the kill switch's list waits behind it and
// touches nothing in the driver.
func TestAStandbyWaitsBehindTheSessionsPolicy(t *testing.T) {
	driver := &fakeDriver{state: StateRunning}
	manager := &Manager{driver: driver, applied: true, session: true}

	if err := manager.Track([]string{`C:\Program Files\App\app.exe`}); err != nil {
		t.Fatalf("tracking behind a session failed: %v", err)
	}

	if driver.clears != 0 || !manager.applied {
		t.Errorf("the session's policy was touched: %d clears, applied %v", driver.clears, manager.applied)
	}
	if len(manager.standby) != 1 {
		t.Errorf("the list was not kept for after the session: %v", manager.standby)
	}
}

// An empty list ends a standby the driver holds, and the same empty list again
// asks nothing of it.
func TestAnEmptyListEndsTheStandby(t *testing.T) {
	driver := &fakeDriver{state: StateRunning}
	manager := &Manager{driver: driver, applied: true, standby: []string{`C:\Program Files\App\app.exe`}}

	if err := manager.Track(nil); err != nil {
		t.Fatalf("ending the standby failed: %v", err)
	}
	if err := manager.Track(nil); err != nil {
		t.Fatalf("ending it again failed: %v", err)
	}

	if driver.clears != 1 || manager.applied || manager.standby != nil {
		t.Errorf("%d clears, applied %v, standby %v; want one clear and nothing held",
			driver.clears, manager.applied, manager.standby)
	}
}

// The session ending without a list to stand by leaves the driver passive, and
// a list kept from before the session ends with the service.
func TestTheServiceGoingLeavesNoStandby(t *testing.T) {
	driver := &fakeDriver{state: StateRunning}
	manager := &Manager{driver: driver, applied: true, session: true, standby: []string{`C:\App\app.exe`}}

	manager.Release()

	if manager.session || manager.standby != nil || driver.clears != 1 {
		t.Errorf("session %v, standby %v, %d clears after the release",
			manager.session, manager.standby, driver.clears)
	}
}

// The standby's address belongs to no interface, and the driver takes it as the
// place it rebinds to.
func TestTheStandbyRebindsToAnAddressNoInterfaceHolds(t *testing.T) {
	if !nowhere.Is4() || nowhere.IsPrivate() || !netip.MustParsePrefix("192.0.2.0/24").Contains(nowhere) {
		t.Fatalf("%v is not in TEST-NET-1", nowhere)
	}
	if _, err := AddressBlob(Addresses{TunnelV4: netip.MustParseAddr("192.168.0.172"), InternetV4: nowhere}); err != nil {
		t.Errorf("the driver's blob refuses the standby: %v", err)
	}
}

var (
	addressesBefore = Addresses{TunnelV4: netip.MustParseAddr("10.8.1.2"), InternetV4: netip.MustParseAddr("192.168.0.172")}
	addressesAfter  = Addresses{TunnelV4: netip.MustParseAddr("10.8.1.3"), InternetV4: netip.MustParseAddr("192.168.0.173")}
)

// A list none of whose paths can be named leaves the driver as it was, the
// addresses included.
func TestAListNoneOfWhosePathsConvertTouchesNothing(t *testing.T) {
	driver := &fakeDriver{state: StateRunning}
	manager := &Manager{driver: driver}

	_, err := manager.configureLocked(addressesAfter, []string{`relative\app.exe`})

	if !errors.Is(err, ErrNoApplications) {
		t.Errorf("error = %v, want %v", err, ErrNoApplications)
	}
	if len(driver.registered) != 0 {
		t.Errorf("the driver was given addresses %v for a list it never got", driver.registered)
	}
}

// A refused list puts back the addresses of the policy still in force, so its
// two halves stay one policy.
func TestARefusedListPutsTheAcceptedAddressesBack(t *testing.T) {
	driver := &fakeDriver{state: StateRunning}
	manager := &Manager{driver: driver}
	chosen := []string{`C:\Windows\notepad.exe`}
	if _, err := manager.configureLocked(addressesBefore, chosen); err != nil {
		t.Fatalf("the first policy was refused: %v", err)
	}

	driver.refusesApplications = true
	if _, err := manager.configureLocked(addressesAfter, chosen); err == nil {
		t.Fatal("a refused list was taken for accepted")
	}

	if got := driver.registered[len(driver.registered)-1]; got != addressesBefore {
		t.Errorf("the driver holds addresses %v, want those of the policy in force %v", got, addressesBefore)
	}
	if !manager.applied {
		t.Error("the policy in force is no longer said to be in")
	}
}

// A network change that leaves the session's policy as it is asks nothing of the
// driver. Any change in it, or a driver that dropped it, does.
func TestOnlyTheSessionsOwnPolicyStillInIsHeld(t *testing.T) {
	chosen := []string{`C:\Windows\notepad.exe`}
	for _, entry := range []struct {
		name      string
		change    func(manager *Manager, driver *fakeDriver)
		addresses Addresses
		chosen    []string
		want      bool
	}{
		{"the same policy", func(*Manager, *fakeDriver) {}, addressesBefore, chosen, true},
		{"new addresses", func(*Manager, *fakeDriver) {}, addressesAfter, chosen, false},
		{"the include mode", func(*Manager, *fakeDriver) {}, addressesBefore.Inverted(), chosen, false},
		{"a new list", func(*Manager, *fakeDriver) {}, addressesBefore,
			[]string{`C:\Windows\notepad.exe`, `C:\Windows\regedit.exe`}, false},
		{"a driver reset from outside", func(_ *Manager, driver *fakeDriver) { driver.state = StateInitialized },
			addressesBefore, chosen, false},
		{"the kill switch's standby", func(manager *Manager, _ *fakeDriver) { manager.held = true },
			addressesBefore, chosen, false},
		{"no session", func(manager *Manager, _ *fakeDriver) { manager.session = false },
			addressesBefore, chosen, false},
	} {
		driver := &fakeDriver{state: StateRunning}
		manager := &Manager{driver: driver, session: true}
		if _, err := manager.configureLocked(addressesBefore, chosen); err != nil {
			t.Fatalf("%s: the policy was refused: %v", entry.name, err)
		}
		entry.change(manager, driver)

		if got := manager.holdsLocked(entry.addresses, entry.chosen); got != entry.want {
			t.Errorf("%s: holds = %v, want %v", entry.name, got, entry.want)
		}
	}
}

// A first policy whose list is refused leaves no addresses in the driver.
func TestARefusedFirstListClearsTheAddresses(t *testing.T) {
	driver := &fakeDriver{state: StateRunning, refusesApplications: true}
	manager := &Manager{driver: driver}

	if _, err := manager.configureLocked(addressesAfter, []string{`C:\Windows\notepad.exe`}); err == nil {
		t.Fatal("a refused list was taken for accepted")
	}

	if driver.clears != 1 || manager.applied {
		t.Errorf("%d clears, applied %v; want the addresses cleared and nothing held", driver.clears, manager.applied)
	}
}

// A standby the driver refused is not taken for held because an earlier one
// was: the same list asked again goes to the driver again.
func TestARefusedStandbyIsNotTakenForHeld(t *testing.T) {
	driver := &fakeDriver{state: StateRunning}
	manager := &Manager{driver: driver, standby: []string{`C:\Windows\notepad.exe`}}
	if err := manager.installStandbyLocked(addressesBefore); err != nil {
		t.Fatalf("the first standby was refused: %v", err)
	}

	driver.refusesApplications = true
	manager.standby = []string{`C:\Windows\regedit.exe`}
	if err := manager.installStandbyLocked(addressesBefore); err == nil {
		t.Fatal("a refused standby was taken for held")
	}

	if manager.standingLocked() {
		t.Error("the same refused list asked again would be answered as held")
	}
	if manager.Holds(manager.standby) {
		t.Error("a refused standby is said to be held")
	}
}

// A standby the driver lost from outside is no longer said to be held, so the
// same list asked again goes to the driver.
func TestAStandbyTheDriverLostIsNotHeld(t *testing.T) {
	driver := &fakeDriver{state: StateRunning}
	chosen := []string{`C:\Windows\notepad.exe`}
	manager := &Manager{driver: driver, standby: chosen}
	if err := manager.installStandbyLocked(addressesBefore); err != nil {
		t.Fatalf("the standby was refused: %v", err)
	}
	if !manager.standingLocked() || !manager.Holds(chosen) {
		t.Fatal("an accepted standby is not said to be held")
	}

	driver.state = StateReady

	if manager.standingLocked() || manager.Holds(chosen) {
		t.Error("a standby the driver lost is said to be held")
	}
}

func TestAProgramIsAnsweredForByThePolicyTheDriverTook(t *testing.T) {
	root := finalTempDir(t)
	game, late, neighbour := filepath.Join(root, "Apps", "Game.exe"), filepath.Join(root, "Apps", "late.exe"), filepath.Join(root, "Apps2", "Game.exe")
	for _, path := range []string{game, neighbour} {
		writeProgram(t, path)
	}
	folder := filepath.Join(root, "Apps") + `\`
	manager := &Manager{driver: &fakeDriver{state: StateRunning}, session: true}
	if _, err := manager.configureLocked(Addresses{}, []string{folder}); err != nil {
		t.Fatal(err)
	}
	writeProgram(t, late)

	for program, want := range map[string]Membership{
		strings.ToUpper(game): {Entry: folder, InForce: true},
		late:                  {InForce: true},
		neighbour:             {InForce: true},
	} {
		if answer := manager.Chosen(program); answer != want {
			t.Errorf("%s is %+v, want %+v", program, answer, want)
		}
	}
	manager.session = false
	if answer := manager.Chosen(game); answer != (Membership{}) {
		t.Errorf("without a session it is %+v", answer)
	}
}

func TestAProgramIsAnsweredForByTheBlocksList(t *testing.T) {
	root := finalTempDir(t)
	game := filepath.Join(root, "game.exe")
	writeProgram(t, game)
	manager := &Manager{}

	if programs := manager.FollowBlocked([]string{root + `\`}); !slices.Equal(programs, []string{game}) {
		t.Errorf("the block is handed %q, want the program of the folder", programs)
	}
	if answer := manager.Blocked(game); answer != (Membership{Entry: root + `\`, InForce: true}) {
		t.Errorf("a program of the folder is %+v", answer)
	}
	manager.FollowBlocked(nil)
	if answer := manager.Blocked(game); answer != (Membership{}) {
		t.Errorf("with the block gone it is %+v", answer)
	}
}
