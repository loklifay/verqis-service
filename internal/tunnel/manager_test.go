package tunnel

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/netid"
	"verqis-service/internal/netstate"
	"verqis-service/internal/route"
	"verqis.local/wgextras"
)

// termsOf leaves a config that would not read with nothing but its bytes.
func termsOf(raw []byte) startTerms {
	terms, _ := startTermsOf(raw)
	return terms
}

func TestProtocolOfReadsTheKey(t *testing.T) {
	protocol, err := ProtocolOf([]byte(`{"protocol": "xray", "hostName": "a"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if protocol != "xray" {
		t.Errorf("protocol = %q, want xray", protocol)
	}

	if _, err = ProtocolOf([]byte("not json")); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("error = %v, want %v", err, ErrInvalidConfig)
	}
}

func TestEachProtocolPicksItsBackend(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	for _, protocol := range []string{protocolAwg, protocolWireGuard} {
		chosen, err := manager.backendFor(protocol, ProxySession{})
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", protocol, err)
		}
		if chosen != backend(manager.wireGuard) {
			t.Errorf("%s went somewhere other than the WireGuard controller", protocol)
		}
	}

	for _, protocol := range []string{protocolXray, protocolSSXray} {
		chosen, err := manager.backendFor(protocol, ProxySession{})
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", protocol, err)
		}
		if chosen != backend(manager.xray) {
			t.Errorf("%s went somewhere other than the XRay controller", protocol)
		}
	}

	if _, err := manager.backendFor("openvpn", ProxySession{}); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("openvpn error = %v, want %v", err, ErrInvalidConfig)
	}
}

func TestASecondStartDuringTheFirstIsRefused(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	first := []byte(`{"protocol":"awg","first":true}`)
	claim, err := manager.beginStart(backend(manager.wireGuard), termsOf(first), originAsked, 0)
	if err != nil {
		t.Fatalf("the first start was refused: %v", err)
	}

	if _, err = manager.beginStart(backend(manager.xray), termsOf([]byte(`{"protocol":"xray"}`)), originAsked, 0); !errors.Is(err, ErrAlreadyRunning) {
		t.Errorf("the second start answered %v, want %v", err, ErrAlreadyRunning)
	}

	manager.mutex.Lock()
	held := string(manager.config)
	manager.mutex.Unlock()
	if held != string(first) {
		t.Errorf("the config of the running tunnel is %q", held)
	}

	// The failed start restores the previous config, not the one the loser read.
	manager.endStart(false, claim)
	manager.mutex.Lock()
	left := len(manager.config)
	manager.mutex.Unlock()
	if left != 0 {
		t.Errorf("%d bytes of config left behind by a start that failed", left)
	}
}

func TestAStopEndsTheLookupsOfTheStartItSupersedes(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	token := manager.stopCount()
	starting := manager.intentContext(token)

	manager.Stop(false)

	select {
	case <-starting.Done():
	default:
		t.Fatal("the start's lookups outlived the stop")
	}
	if err := manager.intentContext(token).Err(); err == nil {
		t.Error("a start the stop superseded was handed a live context")
	}
	if err := manager.intentContext(manager.stopCount()).Err(); err != nil {
		t.Errorf("the next start was handed an ended context: %v", err)
	}
}

func TestAStopWithNothingUpIsStillHeardAndCounted(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	var heard []Snapshot
	manager.OnChange = func() {
		snapshot := manager.Snapshot()
		heard = append(heard, snapshot)
	}

	manager.Stop(false)

	if len(heard) != 1 || !heard[0].StopAsked || heard[0].Stops != 1 {
		t.Fatalf("heard %+v, want one stop asked and counted", heard)
	}
}

func TestAnInterimStopIsHeardButNotCounted(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	var heard []Snapshot
	manager.OnChange = func() {
		snapshot := manager.Snapshot()
		heard = append(heard, snapshot)
	}

	manager.StopInterim()
	manager.StopForSwitch()

	if len(heard) != 2 || heard[0].Stops != 0 || heard[1].Stops != 0 {
		t.Fatalf("heard %+v, want both stops heard and neither counted", heard)
	}
}

func TestAStartItsClientStoppedAfterIsNotMadeWhenItArrivesLate(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	window := "window-1"

	manager.StopOrdered(Order{Client: window, Seq: 2}, func() { manager.Stop(false) })

	if _, err := manager.StartOrdered([]byte(`{"protocol":"awg"}`), Order{Client: window, Seq: 1}); !errors.Is(err, ErrOvertaken) {
		t.Fatalf("the late start answered %v, want %v", err, ErrOvertaken)
	}
	manager.mutex.Lock()
	active := manager.active
	manager.mutex.Unlock()
	if active != nil {
		t.Error("the start the window had stopped since raised a tunnel")
	}
}

func TestAStopOrdersOnlyTheStartsOfItsOwnClientSentBeforeIt(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.StopOrdered(Order{Client: "window-1", Seq: 2}, func() {})

	for _, order := range []Order{{Client: "window-1", Seq: 3}, {Client: "window-2", Seq: 1}, {}} {
		if _, err := manager.StartOrdered([]byte(`{}`), order); errors.Is(err, ErrOvertaken) {
			t.Errorf("%+v was taken for overtaken", order)
		}
	}
}

func TestAStopItsClientStartedAfterIsNotMadeWhenItArrivesLate(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	manager.startUnattended = func([]byte, startOrigin, int) error { return nil }
	window := "window-1"
	stop := func() { manager.Stop(false) }

	if _, err := manager.StartOrdered([]byte(waitingConfig), Order{Client: window, Seq: 2}); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}
	if manager.StopOrdered(Order{Client: window, Seq: 1}, stop) {
		t.Error("the stop the window had started since was made")
	}
	if !manager.holding() || manager.Snapshot().Stops != 0 {
		t.Fatal("the late stop took down the start sent after it")
	}

	if !manager.StopOrdered(Order{Client: "window-2", Seq: 1}, stop) || manager.holding() {
		t.Error("the stop of another window was not made")
	}
	if !manager.StopOrdered(Order{Client: window, Seq: 3}, stop) || manager.Snapshot().Stops != 2 {
		t.Error("the stop the window sent after its start was not made")
	}
}

func TestAStopItsClientStoppedAfterIsNotMadeWhenItArrivesLate(t *testing.T) {
	closing := func(m *Manager) { m.Stop(false) }
	opening := func(m *Manager) { m.Stop(true) }
	switching := (*Manager).StopForSwitch
	for name, test := range map[string]struct {
		later, late func(*Manager)
		mode        killswitch.Mode
		events      []string
	}{
		"one that opens the network":  {closing, opening, killswitch.Strict, []string{"block"}},
		"one that closes the network": {opening, closing, killswitch.Off, []string{"block", "release"}},
		"one before a switch":         {switching, opening, killswitch.Strict, []string{"block"}},
	} {
		t.Run(name, func(t *testing.T) {
			manager, filters := pausedManager(t, killswitch.Strict)
			window := "window-1"

			manager.StopOrdered(Order{Client: window, Seq: 3}, func() { test.later(manager) })
			if manager.StopOrdered(Order{Client: window, Seq: 2}, func() { test.late(manager) }) {
				t.Error("the stop the window had stopped again since was made")
			}

			if mode := manager.killSwitch.Mode(); mode != test.mode {
				t.Errorf("mode = %q, want %q as the later stop left it", mode, test.mode)
			}
			if !slices.Equal(filters.events, test.events) {
				t.Errorf("the filters went %v, want %v", filters.events, test.events)
			}
			if _, err := manager.StartOrdered(unrunnableConfig, Order{Client: window, Seq: 4}); errors.Is(err, ErrOvertaken) {
				t.Error("the start the window sent last was taken for overtaken")
			}
		})
	}
}

func TestAStopWhileStartingIsNotLost(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	// The reconnect flag is on, so a wrongly committed start would set returnWanted.
	raw := []byte(`{"protocol":"awg","reconnectOnNetworkChange":true}`)
	session := &standing{state: StateDisconnected}

	token := manager.stopCount()
	claim, err := manager.beginStart(backend(session), termsOf(raw), originAsked, token)
	if err != nil {
		t.Fatalf("the start was refused: %v", err)
	}
	session.set(StateConnecting)

	// The stop lands while the start is still resolving, with nothing up to stop yet.
	manager.Stop(false)

	session.set(StateConnected) // The session comes up after the stop has passed.
	manager.endStart(true, claim)

	if manager.commitStart(termsOf(raw), token, claim.session) != 0 {
		t.Fatal("a start committed over a stop that arrived while it ran")
	}

	if session.Snapshot().State != StateDisconnected {
		t.Error("the tunnel that came up after the stop was left standing")
	}
	manager.mutex.Lock()
	wanted := manager.returnWanted
	manager.mutex.Unlock()
	if wanted {
		t.Error("the reconnect intent was restored behind a manual stop")
	}
}

func TestAStartUnderWayWhenTheServiceClosesIsNotCommitted(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.returnWanted = true

	raw := []byte(`{"protocol":"awg","reconnectOnNetworkChange":false}`)
	session := &standing{state: StateDisconnected}
	token := manager.stopCount()
	claim, err := manager.beginStart(backend(session), termsOf(raw), originAsked, token)
	if err != nil {
		t.Fatalf("the start was refused: %v", err)
	}
	session.set(StateConnecting)

	manager.Close()

	session.set(StateConnected)
	manager.endStart(true, claim)
	if manager.commitStart(termsOf(raw), token, claim.session) != 0 {
		t.Fatal("a start committed after the service began closing")
	}
	manager.mutex.Lock()
	wanted := manager.returnWanted
	manager.mutex.Unlock()
	if !wanted {
		t.Error("closing gave up the return a restart is meant to bring back")
	}
}

func TestAClosedManagerRefusesChangesAndStarts(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.Close()

	if _, err := manager.Admit(); !errors.Is(err, ErrShuttingDown) {
		t.Errorf("Admit = %v, want %v", err, ErrShuttingDown)
	}
	if err := manager.Start([]byte(`{"protocol":"awg"}`)); !errors.Is(err, ErrShuttingDown) {
		t.Errorf("Start = %v, want %v", err, ErrShuttingDown)
	}
	if manager.settle(manager.stopCount(), "a test") {
		t.Error("a start decided after closing still counts as the last word")
	}
}

func TestCloseWaitsForAChangeLetInBefore(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	release, err := manager.Admit()
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	closed := make(chan struct{})
	go func() {
		manager.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while a change was still under way")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return once the change was over")
	}
}

func TestSnapshotBeforeAnythingStarted(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	if state := manager.Snapshot().State; state != StateDisconnected {
		t.Errorf("state = %q, want %q", state, StateDisconnected)
	}
	manager.Stop(false) // Must not panic on an absent backend.
}

func TestTheSnapshotNamesTheSessionOnlyWhileItRuns(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.config = []byte(`{"protocol": "xray", "description": "Home",
		"sessionServerId": "a3f1c2", "sessionContainer": "amnezia-xray"}`)
	backend := &standing{state: StateConnected}
	manager.active = backend

	want := SessionIdentity{
		ServerID:    "a3f1c2",
		Container:   "amnezia-xray",
		Description: "Home",
		Protocol:    "xray",
		IPv6:        "block",
		Resolver:    SessionResolver{Transport: "plain"},
	}
	if got := manager.Snapshot().Session; got != want {
		t.Errorf("session = %+v, want %+v", got, want)
	}

	backend.set(StateDisconnected)
	if got := manager.Snapshot().Session; got.Known() {
		t.Errorf("a disconnected tunnel still names %+v", got)
	}
}

func TestTheSnapshotNamesTheSessionTheConfigWasReplacedWith(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.active = &standing{state: StateConnected}
	manager.config = []byte(`{"protocol": "xray", "sessionServerId": "home"}`)
	manager.Snapshot()

	manager.mutex.Lock()
	manager.config = []byte(`{"protocol": "xray", "sessionServerId": "away"}`)
	manager.mutex.Unlock()

	if got := manager.Snapshot().Session.ServerID; got != "away" {
		t.Errorf("the snapshot names %q, the session before the config was replaced", got)
	}
}

// The size is read each tick: automatic sizing moves it under a live session.
func TestTheStatisticsCarryTheSizeTheAdapterHasNow(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	session := &adapted{stopping{standing: standing{state: StateConnected}, stopped: make(chan struct{})}}
	manager.active = session
	size := 1420
	manager.interfaceSizes = func(luid uint64) route.Sizes {
		if luid != 7 {
			return route.Sizes{}
		}
		return route.Sizes{IPv4: size, IPv6: 1500}
	}
	var sent []int
	manager.OnStatistics = func(statistics Statistics) { sent = append(sent, statistics.InterfaceSizes.Smaller()) }
	var said handlers
	manager.observe(session, func(installed handlers) { said = installed })

	said.statistics(Statistics{})
	size = 1280
	said.statistics(Statistics{})

	if !slices.Equal(sent, []int{1420, 1280}) {
		t.Errorf("the ticks carried %v, want the size the adapter had at each", sent)
	}
}

// The client divides by the time between samples, so each carries when it was read.
func TestEveryStatisticsSampleCarriesWhenItWasRead(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	session := &adapted{stopping{standing: standing{state: StateConnected}, stopped: make(chan struct{})}}
	manager.active = session
	var sent []time.Time
	manager.OnStatistics = func(statistics Statistics) { sent = append(sent, statistics.Sampled) }
	var said handlers
	manager.observe(session, func(installed handlers) { said = installed })

	read := time.Now().Add(-time.Second)
	before := time.Now()
	said.statistics(Statistics{Sampled: read})
	said.statistics(Statistics{})

	if len(sent) != 2 {
		t.Fatalf("%d samples went out, want 2", len(sent))
	}
	if !sent[0].Equal(read) {
		t.Errorf("a sample read at %v went out as read at %v", read, sent[0])
	}
	if sent[1].Before(before) {
		t.Errorf("a sample nobody stamped went out as read at %v", sent[1])
	}
}

func TestOnlyAStopAskedForIsReportedAsOne(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	backend := &standing{state: StateConnected}
	manager.active = backend

	backend.set(StateDisconnected)
	if manager.Snapshot().StopAsked {
		t.Error("a tunnel that went down on its own was reported as stopped")
	}

	backend.set(StateConnected)
	manager.Stop(false)
	if !manager.Snapshot().StopAsked {
		t.Error("a stop that was asked for was not reported")
	}
}

func TestAnUnknownProtocolNeverReachesABackend(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	err := manager.Start([]byte(`{"protocol": "openvpn"}`))
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("error = %v, want %v", err, ErrInvalidConfig)
	}
	if manager.activeBackend() != nil {
		t.Error("a backend was made active by a config nothing can run")
	}
}

func TestWaitingForATunnelThatIsAlreadyDown(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	started := time.Now()
	if !manager.WaitForDisconnected(5 * time.Second) {
		t.Fatal("nothing was running and the wait still timed out")
	}
	if waited := time.Since(started); waited > time.Second {
		t.Errorf("waited %v for a tunnel that was never up", waited)
	}
}

func TestATunnelAlreadyDownNeedsNoTimeToBeWaitedFor(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	for range 100 {
		if !manager.WaitForDisconnected(0) {
			t.Fatal("a wait with no time left missed a tunnel that was down")
		}
	}
}

func TestWaitingIsSignalledByTheStateItWaitsFor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, _ := managerWithOwnStores(t)
		manager.active = manager.wireGuard
		manager.wireGuard.state = StateConnected

		done := make(chan bool, 1)
		go func() { done <- manager.WaitForDisconnected(5 * time.Second) }()

		// The call the controller makes on its way down.
		synctest.Wait()
		manager.noteTunnelState(manager.wireGuard, StateDisconnected)

		if reached := <-done; !reached {
			t.Error("the wait timed out over a tunnel that came down")
		}
	})
}

func TestWaitsGivenUpOnAStuckStopLeaveNothingBehindAndTheNextIsSignalled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, _ := managerWithOwnStores(t)
		session := &slowToStop{standing{state: StateConnected}}
		manager.active = session
		session.Stop()

		for range 3 {
			if manager.WaitForDisconnected(10 * time.Millisecond) {
				t.Fatal("a stuck stop was waited out")
			}
		}
		if first, second := manager.disconnected(), manager.disconnected(); first != second {
			t.Error("each wait on one stop keeps its own signal")
		}

		done := make(chan bool, 1)
		go func() { done <- manager.WaitForDisconnected(5 * time.Second) }()
		synctest.Wait()
		session.set(StateDisconnected)
		manager.noteTunnelState(session, StateDisconnected)
		if !<-done {
			t.Error("the wait timed out over a tunnel that came down")
		}
	})
}

func TestAKillSwitchModeNobodyKnowsChangesNothing(t *testing.T) {
	for _, word := range []string{"", "strcit", "null"} {
		manager, filters := pausedManager(t, killswitch.Strict)
		if err := manager.killSwitchStore.Save(killswitch.Saved{Mode: killswitch.Strict}); err != nil {
			t.Fatalf("could not write the mode down: %v", err)
		}
		before := len(filters.events)

		err := manager.SetKillSwitch(word, nil, []string{"C:\a.exe"})

		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%q: error = %v, want %v", word, err, ErrInvalidConfig)
		}
		if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
			t.Errorf("%q: mode = %q, want %q", word, mode, killswitch.Strict)
		}
		if len(filters.events) != before {
			t.Errorf("%q: the filters were touched: %v", word, filters.events[before:])
		}
		if saved, _ := manager.killSwitchStore.Load(); saved.Mode != killswitch.Strict {
			t.Errorf("%q: mode written down = %q, want %q", word, saved.Mode, killswitch.Strict)
		}
	}
}

func TestOffSaidPlainlyTurnsTheKillSwitchOff(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)

	if err := manager.SetKillSwitch(" OFF ", nil, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if mode := manager.killSwitch.Mode(); mode != killswitch.Off {
		t.Errorf("mode = %q, want %q", mode, killswitch.Off)
	}
}

func TestAKillSwitchChoiceIsInstalledOnce(t *testing.T) {
	for _, change := range []struct {
		name       string
		mode       killswitch.Mode
		allowedDNS []string
		chosen     []string
		want       []string
	}{
		{"other programs and resolvers", killswitch.Strict, []string{"9.9.9.9"}, []string{`C:\Games\game.exe`}, []string{"block"}},
		{"off with the programs dropped", killswitch.Off, nil, nil, []string{"release"}},
	} {
		manager, filters := pausedManager(t, killswitch.Off)
		if err := manager.SetKillSwitch(string(killswitch.Strict), []string{"1.1.1.1"}, []string{`C:\App\app.exe`}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		before := len(filters.events)

		if err := manager.SetKillSwitch(string(change.mode), change.allowedDNS, change.chosen); err != nil {
			t.Fatalf("%s: unexpected error: %v", change.name, err)
		}

		if got := filters.events[before:]; !slices.Equal(got, change.want) {
			t.Errorf("%s: filters did %v, want %v", change.name, got, change.want)
		}
	}
}

func TestAKillSwitchModeThatCouldNotBeWrittenDownStaysInForce(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	manager.killSwitchStore = killswitch.NewStore(filepath.Join(blocker, "killswitch.json"))

	err := manager.SetKillSwitch(string(killswitch.Strict), []string{"1.1.1.1"}, nil)

	if !errors.Is(err, ErrKillSwitchUnsaved) {
		t.Errorf("error = %v, want %v", err, ErrKillSwitchUnsaved)
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode = %q, want %q", mode, killswitch.Strict)
	}
}

func TestAKillSwitchModeNotWrittenDownIsWrittenAsTheServiceCloses(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	manager.killSwitchWrites.Pace = jsonstore.Pace{First: time.Hour}
	unblock := blockPath(t, killSwitchStorePath(data))

	for _, mode := range []killswitch.Mode{killswitch.Strict, killswitch.Soft} {
		if err := manager.SetKillSwitch(string(mode), nil, nil); !errors.Is(err, ErrKillSwitchUnsaved) {
			t.Fatalf("%s: error = %v, want %v", mode, err, ErrKillSwitchUnsaved)
		}
	}
	unblock()
	manager.Close()

	if saved, _ := killswitch.NewStore(killSwitchStorePath(data)).Load(); saved.Mode != killswitch.Soft {
		t.Errorf("the next run reads %q, want the last mode chosen", saved.Mode)
	}
}

func TestTheEarlierNetworksAreForgottenOnceTheyAllWent(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	calls := 0
	failing := true
	manager.forgetNetworks = func() (int, error) {
		calls++
		if failing {
			return 0, errors.New("access is denied")
		}
		return 6, nil
	}

	manager.forgetOldNetworks()
	failing = false
	manager.forgetOldNetworks()
	manager.forgetOldNetworks()

	if calls != 2 {
		t.Errorf("forgot %d times, want a retry after the failure and nothing after the success", calls)
	}
}

// A run of deletions is one check, and the churn of another program does not
// enumerate WFP back to back.
func TestADeletionHeardIsCheckedAfterItSettles(t *testing.T) {
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

	if at := verifyHeardAt(now, time.Time{}); !at.Equal(now.Add(killSwitchSettle)) {
		t.Errorf("a first deletion is checked at %v, want %v", at, now.Add(killSwitchSettle))
	}
	last := now.Add(-2 * time.Second)
	if at := verifyHeardAt(now, last); !at.Equal(last.Add(killSwitchEventGap)) {
		t.Errorf("a deletion just after a check is checked at %v, want %v", at, last.Add(killSwitchEventGap))
	}
}

// Each tick ends the subscription before raising the next one, and a refusal is
// said once for the whole run of them.
func TestTheWatchOfTheKillSwitchIsRaisedAgain(t *testing.T) {
	stopped := 0
	refuse := false
	manager := &Manager{watchKillSwitch: func(func()) (func(), error) {
		if refuse {
			return nil, errors.New("BFE is not running")
		}
		return func() { stopped++ }, nil
	}}

	watching := manager.rewatchKillSwitch(nil, func() {})
	watching = manager.rewatchKillSwitch(watching, func() {})
	if stopped != 1 {
		t.Fatalf("%d subscriptions ended, want the first", stopped)
	}

	refuse = true
	watching = manager.rewatchKillSwitch(watching, func() {})
	if !watching.refused || stopped != 2 {
		t.Fatalf("refused = %v with %d ended, want a refusal after the second", watching.refused, stopped)
	}
	watching.stop()

	refuse = false
	if watching = manager.rewatchKillSwitch(watching, func() {}); watching.refused {
		t.Error("a subscription that came back is still taken for refused")
	}
}

// raisedOn has [session] come up as a start of its own, the way [Manager.start]
// raises a backend, and answers the claim it made.
func raisedOn(t *testing.T, manager *Manager, session *standing) startClaim {
	t.Helper()
	token := manager.stopCount()
	claim, err := manager.beginStart(session, termsOf([]byte(sampleConfig)), originAsked, token)
	if err != nil {
		t.Fatalf("the start was refused: %v", err)
	}
	session.set(StateConnected)
	manager.endStart(true, claim)
	if manager.commitStart(termsOf([]byte(sampleConfig)), token, claim.session) == 0 {
		t.Fatal("the start was superseded")
	}
	return claim
}

func TestAStartAStopOvertookTakesDownOnlyItsOwnSession(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	earlier, later := &standing{}, &standing{}
	token := manager.stopCount()
	claim, err := manager.beginStart(earlier, termsOf([]byte(sampleConfig)), originAsked, token)
	if err != nil {
		t.Fatalf("the start was refused: %v", err)
	}
	earlier.set(StateConnected)
	manager.endStart(true, claim)

	// A stop and a start of another client go through before the start commits.
	manager.Stop(false)
	raisedOn(t, manager, later)

	if manager.commitStart(termsOf([]byte(sampleConfig)), token, claim.session) != 0 {
		t.Fatal("the start committed over the stop")
	}
	if state := later.Snapshot().State; state != StateConnected {
		t.Errorf("the session started after the stop is %v", state)
	}
}

func TestTheLateStepOfAStopLeavesWhatWasStartedAfterItsWord(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	manager.startUnattended = func([]byte, startOrigin, int) error { return nil }
	decided := manager.decideStop(false, true, EndStopped)

	if err := manager.start([]byte(waitingConfig), originAsked, manager.stopCount()); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}
	manager.finishStop(decided)

	if !manager.holding() {
		t.Error("the stop dropped the start held after its word")
	}

	manager, _ = managerWithOwnStores(t)
	decided = manager.decideStop(false, true, EndStopped)
	later := &standing{}
	raisedOn(t, manager, later)
	manager.switchServerAfter(time.Hour)
	manager.mutex.Lock()
	scheduled := manager.serverSwitch
	manager.mutex.Unlock()
	manager.finishStop(decided)

	if state := later.Snapshot().State; state != StateConnected {
		t.Errorf("the session started after the stop's word is %v", state)
	}
	manager.mutex.Lock()
	left := manager.serverSwitch
	manager.mutex.Unlock()
	if left != scheduled || !scheduled.Stop() {
		t.Error("the stop called off the move of the session started after its word")
	}
}

func TestARestartOvertakenByAStopAndAStartLeavesTheNewSession(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	earlier := &standing{}
	raisedOn(t, manager, earlier)
	raised := make(chan startOrigin, 1)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return nil
	}
	restart, taken := manager.decideRestart(owedStart{}, nil, nil, "a test", false)
	if !taken {
		t.Fatal("the restart was refused")
	}

	manager.Stop(false)
	later := &standing{}
	raisedOn(t, manager, later)
	manager.raiseDecided(restart)

	if state := later.Snapshot().State; state != StateConnected {
		t.Errorf("the session started after the stop is %v", state)
	}
	select {
	case origin := <-raised:
		t.Errorf("the restart raised the tunnel as %v", origin)
	default:
	}
}

func TestAStartAStopSupersededIsNotAccepted(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	token := manager.stopCount()
	manager.Stop(false)

	accepted, err := manager.startAccepting([]byte(`{"protocol":"awg"}`), originAsked, token)

	if accepted != 0 || err != nil {
		t.Errorf("the superseded start answered %d, %v; want it not accepted", accepted, err)
	}
}

func TestEachAcceptedStartStandsAfterTheOneBefore(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	first := &standing{}
	raisedOn(t, manager, first)
	earlier := manager.accepts
	first.set(StateDisconnected)

	raisedOn(t, manager, &standing{})

	if manager.accepts <= earlier || earlier == 0 {
		t.Errorf("accepted %d then %d, want the later start higher", earlier, manager.accepts)
	}
}

// A refused start leaves the session it found as it was: the same number, the
// same watch of its policy and its counters.
func TestAStartRefusedOverARunningEngineLeavesItsSessionAlone(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	running := &standing{}
	raisedOn(t, manager, running)
	session := manager.sessions

	for _, chosen := range []struct {
		name   string
		active backend
	}{
		{"the same engine", running},
		{"an engine left running beside a session gone down", &standing{state: StateDisconnected}},
	} {
		manager.active = chosen.active
		if _, err := manager.beginStart(running, termsOf([]byte(sampleConfig)), originAsked, manager.stopCount()); !errors.Is(err, ErrAlreadyRunning) {
			t.Errorf("%s: the start answered %v, want %v", chosen.name, err, ErrAlreadyRunning)
		}
		if manager.sessions != session || manager.starting {
			t.Errorf("%s: the refused start moved the session to %d", chosen.name, manager.sessions)
		}
	}
}

// The client sends the cover alone. A restart raises the session from the
// config the service holds.
func TestCoverChangedLiveIsWhatARestartRaises(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.config = []byte(`{"protocol":"awg","hostName":"a.example","awg_config_data":{"client_ip":"10.8.1.2"},` +
		`"trafficCover":{"mode":"quiet","minSize":128,"maxSize":1024,"minPeriod":150,"maxPeriod":850,"quietFor":2000}}`)
	manager.active = &standing{state: StateConnected}
	another := wgextras.CoverPlanOf("steady", 200, 900, 300, 700, 0)

	manager.SetTrafficCover(TrafficCover{Plan: another, Targets: []netip.Addr{netip.MustParseAddr("10.8.1.1")}})

	cover := TrafficCoverFrom(manager.config)
	if cover.Plan != another {
		t.Errorf("a restart would cover by %+v, want %+v", cover.Plan, another)
	}
	if len(cover.Targets) != 1 || cover.Targets[0].String() != "10.8.1.1" {
		t.Errorf("a restart would cover at %v", cover.Targets)
	}
	if !bytes.Contains(manager.config, []byte(`"hostName":"a.example"`)) {
		t.Errorf("the rest of the config became %s", manager.config)
	}

	manager.SetTrafficCover(TrafficCover{})

	if cover := TrafficCoverFrom(manager.config); cover.Plan.Valid() {
		t.Errorf("a restart would cover by %+v after cover stopped", cover.Plan)
	}
}

func TestCoverChangedWhileAStartWaitsIsWhatTheNetworkRaises(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	raised := make(chan []byte, 1)
	manager.startUnattended = func(raw []byte, _ startOrigin, _ int) error {
		raised <- raw
		return nil
	}
	waiting := `{"protocol":"awg","hostName":"198.51.100.7","awg_config_data":{},"waitForNetwork":true,` +
		`"trafficCover":{"mode":"quiet","minSize":128,"maxSize":1024,"minPeriod":150,"maxPeriod":850,"quietFor":2000}}`
	if err := manager.start([]byte(waiting), originAsked, manager.stopCount()); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}

	manager.SetTrafficCover(TrafficCover{})
	standIn(manager, otherNetwork)
	manager.onNetworkSettled()

	select {
	case raw := <-raised:
		if cover := TrafficCoverFrom(raw); cover.Plan.Valid() {
			t.Errorf("the held start covers by %+v after cover stopped", cover.Plan)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the start was not raised once the network arrived")
	}
}

// The address a probe chose serves the start it came with: the session kept,
// and every raise after it, names the server by its name.
func TestTheSessionKeepsTheNameOverTheAddressAProbeChose(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	raised := make(chan []byte, 1)
	manager.startUnattended = func(raw []byte, _ startOrigin, _ int) error {
		raised <- raw
		return nil
	}
	sent := `{"protocol":"awg","hostName":"vpn.example","awg_config_data":{"hostName":"vpn.example"},` +
		`"waitForNetwork":true,"answeringAddress":"198.51.100.8"}`
	if err := manager.start([]byte(sent), originAsked, manager.stopCount()); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}

	manager.mutex.Lock()
	kept := manager.config
	manager.mutex.Unlock()
	if bytes.Contains(kept, []byte("answeringAddress")) {
		t.Errorf("the session keeps %s", kept)
	}
	standIn(manager, otherNetwork)
	manager.onNetworkSettled()

	select {
	case raw := <-raised:
		if bytes.Contains(raw, []byte("answeringAddress")) || !bytes.Contains(raw, []byte(`"hostName":"vpn.example"`)) {
			t.Errorf("the start raised later is %s", raw)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the start was not raised once the network arrived")
	}
}

func TestTheSnapshotNamesTheServerOnlyWhileASessionStands(t *testing.T) {
	manager, standing := managerUnderTunnel(t, trustedNetwork)
	server := netip.MustParseAddr("203.0.113.5")
	manager.active = &endpointBackend{standingBackend: standing, endpoint: server}

	if got := manager.Snapshot().Entry; got != server {
		t.Errorf("a connected session named %v, want %v", got, server)
	}
	standing.Stop()
	if got := manager.Snapshot().Entry; got.IsValid() {
		t.Errorf("a stopped session still named %v", got)
	}
}

// shaking is an engine whose handshakes are read while the session behind it
// changes, as a stop and a start reusing it would.
type shaking struct {
	standing
	read    int
	changes func(read int)
}

func (s *shaking) handshakeHistory() HandshakeHistory {
	s.read++
	s.changes(s.read)
	return HandshakeHistory{Count: s.read}
}

// A session that changes while its diagnostics are gathered is gathered again,
// so the settings and the counters are of one session. One that keeps changing
// is said so.
func TestDiagnosticsAreOfOneSession(t *testing.T) {
	for name, want := range map[string]struct {
		changesOn  int
		handshakes int
		protocol   string
		unsettled  bool
	}{
		"settled":           {changesOn: 0, handshakes: 1, protocol: "awg"},
		"changed once":      {changesOn: 1, handshakes: 2, protocol: "xray"},
		"changed each time": {changesOn: -1, handshakes: 2, unsettled: true},
	} {
		t.Run(name, func(t *testing.T) {
			engine := &shaking{standing: standing{state: StateConnected}}
			manager := liveManager(t, engine, []byte(`{"protocol": "awg"}`))
			engine.changes = func(read int) {
				if want.changesOn != -1 && read != want.changesOn {
					return
				}
				manager.mutex.Lock()
				manager.sessions++
				manager.config = []byte(`{"protocol": "xray"}`)
				manager.mutex.Unlock()
			}

			report := manager.Diagnostics()

			if report.Handshakes.Count != want.handshakes || report.Unsettled != want.unsettled ||
				(!want.unsettled && report.Protocol != want.protocol) {
				t.Errorf("gathered %d handshakes of %q, unsettled %v; want %d of %q, unsettled %v",
					report.Handshakes.Count, report.Protocol, report.Unsettled,
					want.handshakes, want.protocol, want.unsettled)
			}
		})
	}
}

func TestTheDiagnosticsTellTheStateAndAgeTheStatusDoes(t *testing.T) {
	manager, _ := managerHoldingAStart(t)

	if got := manager.Diagnostics().Snapshot.State; got != StateWaiting {
		t.Errorf("the diagnostics of a start held for the network say %v", got)
	}

	manager.Stop(false)
	if got := manager.Diagnostics().Snapshot.State; got != StateDisconnected {
		t.Errorf("the diagnostics after the stop say %v", got)
	}

	manager.mutex.Lock()
	manager.active = &standing{state: StateConnected}
	manager.carried.started = time.Now().Add(-time.Hour)
	manager.mutex.Unlock()
	if got := manager.Diagnostics().Snapshot.ConnectedFor; got < time.Hour {
		t.Errorf("the diagnostics count %v, not the age the handover carried", got)
	}
}

func configOn(id string) []byte {
	return fmt.Appendf(nil, `{"protocol": "awg", "sessionServerId": %q}`, id)
}

func TestAStatusNamesTheServerOfTheEntryItNames(t *testing.T) {
	for _, changes := range []int{1, 100} {
		sessions := []struct {
			id    string
			entry netip.Addr
		}{{"a", netip.MustParseAddr("203.0.113.1")}, {"b", netip.MustParseAddr("203.0.113.2")}}
		up := func(index int) backend {
			return &endpointBackend{standingBackend: newStandingBackend(StateConnected), endpoint: sessions[index%2].entry}
		}
		manager := liveManager(t, up(0), configOn("a"))
		reads := 0
		manager.readReachability = func(uint64) netstate.State {
			if reads++; reads <= changes {
				manager.mutex.Lock()
				manager.sessions++
				manager.active, manager.config = up(reads), configOn(sessions[reads%2].id)
				manager.mutex.Unlock()
			}
			return netstate.Validated
		}

		got := manager.Snapshot()

		if reads != 2 {
			t.Errorf("read %d times over %d changes, want twice", reads, changes)
		}
		index := slices.IndexFunc(sessions, func(session struct {
			id    string
			entry netip.Addr
		}) bool {
			return session.id == got.Session.ServerID
		})
		if index < 0 || sessions[index].entry != got.Entry {
			t.Errorf("the entry %v is told of server %q", got.Entry, got.Session.ServerID)
		}
	}
}
