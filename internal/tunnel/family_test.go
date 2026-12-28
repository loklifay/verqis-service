package tunnel

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"verqis-service/internal/clienttest"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/route"
	"verqis-service/internal/within"
)

func TestAServerOfTheOtherEngineIsAChangeOfFamily(t *testing.T) {
	wireGuard := func(host, extra string) []byte {
		return fmt.Appendf(nil, `{"protocol":"awg","hostName":%q,"sessionServerId":%q,"dns1":"10.8.1.1",`+
			`"awg_config_data":{"client_ip":"10.8.1.2"}%s}`, host, host, extra)
	}
	xray := func(host, extra string) []byte {
		return fmt.Appendf(nil, `{"protocol":"xray","hostName":%q,"sessionServerId":%q,"dns1":"1.1.1.1",`+
			`"xray_config_data":{"config":"{}"}%s}`, host, host, extra)
	}
	const rules = `,"domainRules":[{"kind":"zone","value":"example.org","direction":"tunnel"}]`
	for _, test := range []struct {
		name          string
		running, next []byte
		family        bool
	}{
		{"AmneziaWG to XRay", wireGuard("a.example", ""), xray("b.example", ""), true},
		{"XRay to AmneziaWG", xray("b.example", ""), wireGuard("a.example", ""), true},
		{"the other engine with the same rules", wireGuard("a.example", rules), xray("b.example", rules), true},
		{"the same engine", wireGuard("a.example", ""), wireGuard("b.example", ""), false},
		{"the other engine with other rules", wireGuard("a.example", ""), xray("b.example", rules), false},
		{"the other engine as a port", wireGuard("a.example", ""), xray("b.example", `,"proxy":{"mode":"loopback","port":1080}`), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			running, next := mustDecode(t, test.running), mustDecode(t, test.next)
			if got := familyChangeBetween(running, next); got != test.family {
				t.Errorf("a change of engine: %v, want %v", got, test.family)
			}
			if !reflect.DeepEqual(running, mustDecode(t, test.running)) || !reflect.DeepEqual(next, mustDecode(t, test.next)) {
				t.Error("the configs compared were changed")
			}
		})
	}
}

const familyPairsPath = "../../../verqis-client/test/data/tunnel/family_pairs.json"

func TestOnePolicyWrittenForEitherEngineIsAChangeOfFamily(t *testing.T) {
	var shared struct {
		Pairs []struct {
			About     string          `json:"about"`
			Policy    string          `json:"policy"`
			WireGuard json.RawMessage `json:"wireGuard"`
			XRay      json.RawMessage `json:"xray"`
		} `json:"pairs"`
	}
	clienttest.Cases(t, familyPairsPath, &shared)
	if len(shared.Pairs) == 0 {
		t.Fatal("no pairs to compare")
	}
	for _, from := range shared.Pairs {
		wireGuard, xray := mustDecode(t, from.WireGuard), mustDecode(t, from.XRay)
		for _, to := range shared.Pairs {
			same := from.Policy == to.Policy
			if got := familyChangeBetween(wireGuard, mustDecode(t, to.XRay)); got != same {
				t.Errorf("AmneziaWG under %s to XRay under %s: %v, want %v", from.About, to.About, got, same)
			}
			if got := familyChangeBetween(xray, mustDecode(t, to.WireGuard)); got != same {
				t.Errorf("XRay under %s to AmneziaWG under %s: %v, want %v", from.About, to.About, got, same)
			}
		}
		routed := mustDecode(t, []byte(`{"splitTunnelType": 2, "splitTunnelSites": ["203.0.113.0/24"]}`))
		for key, value := range wireGuard {
			if _, set := routed[key]; !set {
				routed[key] = value
			}
		}
		if familyChangeBetween(routed, xray) || familyChangeBetween(xray, routed) {
			t.Errorf("under %s a subnet past the tunnel was taken for no change", from.About)
		}
		if got := waitingFor(routed, xray); got != WaitsEngine {
			t.Errorf("under %s the change waits for %q, want %q", from.About, got, WaitsEngine)
		}
	}
}

// stoppedAtTheAdapter is a session a stop reaches as a change of engine reads
// its adapter, and that counts what it lets beside it.
type stoppedAtTheAdapter struct {
	standing
	during   func()
	admitted int
}

func (s *stoppedAtTheAdapter) adapterLUID() uint64 {
	if during := s.during; during != nil {
		s.during = nil
		during()
	}
	return 7
}

func (s *stoppedAtTheAdapter) admitBeside() (func(), error) {
	s.admitted++
	return func() {}, nil
}

func TestAStopWhileTheEngineChangesRaisesNoOtherEngine(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	running := []byte(`{"protocol":"awg","hostName":"a.example","awg_config_data":{}}`)
	next := []byte(`{"protocol":"xray","hostName":"b.example","xray_config_data":{"config":"{}"}}`)
	session := &stoppedAtTheAdapter{standing: standing{state: StateConnected}}
	session.during = func() { manager.Stop(false) }
	manager.active = session
	manager.config = running

	taken, err := manager.takeFamily(session, running, manager.sessions, manager.stopCount(), next)

	if taken || err != nil {
		t.Errorf("the change answered %v, %v", taken, err)
	}
	if session.admitted != 0 {
		t.Error("the other engine was let beside a session already stopped")
	}
	if manager.joiningOf(manager.xray) != nil || manager.xray.Snapshot().State != StateDisconnected {
		t.Error("the other engine rose after the stop")
	}
}

func TestAnEngineDownBeforeTheHandoverTakesNothingOver(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	running := []byte(`{"protocol":"awg","hostName":"a.example","awg_config_data":{}}`)
	next := []byte(`{"protocol":"xray","hostName":"b.example","xray_config_data":{"config":"{}"}}`)
	session := &standing{state: StateConnected}
	manager.active = session
	manager.config = running
	target := &standing{state: StateDisconnected}
	var said handlers
	manager.observe(target, func(installed handlers) { said = installed })
	joined := &joining{source: target, settled: make(chan error, 1)}
	manager.joining = joined

	said.state(Snapshot{State: StateConnected})
	said.state(Snapshot{State: StateDisconnected})
	err := joined.wait(time.Second)
	if err == nil {
		err = manager.handOver(session, target, joined, running, manager.sessions, manager.stopCount(), next)
	}

	if err == nil {
		t.Error("an engine that went down was handed the session")
	}
	if manager.activeBackend() != session {
		t.Error("the running session is no longer the active one")
	}
}

func TestASampleOfTheEngineHandedOverFromIsNotCountedAgain(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	old := &adapted{stopping{standing: standing{state: StateConnected}, stopped: make(chan struct{})}}
	manager.active = old
	reading := make(chan struct{})
	release := make(chan struct{})
	manager.interfaceSizes = func(uint64) route.Sizes {
		close(reading)
		<-release
		return route.Sizes{}
	}
	var sent []Statistics
	manager.OnStatistics = func(statistics Statistics) { sent = append(sent, statistics) }
	var said handlers
	manager.observe(old, func(installed handlers) { said = installed })
	manager.lastStatistics = Statistics{SentBytes: 100, ReceivedBytes: 200}

	done := make(chan struct{})
	go func() {
		defer close(done)
		said.statistics(Statistics{SentBytes: 150, ReceivedBytes: 300})
	}()
	within.Receive(t, reading, "the sample to read the interface")
	manager.mutex.Lock()
	manager.carried.add(manager.lastStatistics)
	manager.lastStatistics = Statistics{}
	manager.active = &standing{state: StateConnected}
	manager.mutex.Unlock()
	close(release)
	within.Receive(t, done, "the sample to return")

	if len(sent) != 0 {
		t.Errorf("the engine handed over from published %+v", sent)
	}
	manager.mutex.Lock()
	last := manager.lastStatistics
	manager.mutex.Unlock()
	if last != (Statistics{}) {
		t.Errorf("the new session's last sample is the old engine's %+v", last)
	}
}

func TestASampleAfterAChangeOfEngineKeepsWhatSelectorsCarriedApart(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.active = &standing{state: StateConnected}
	manager.carried.add(Statistics{SentBytes: 100, ReceivedBytes: 900, SelectorSentBytes: 40, SelectorReceivedBytes: 500})

	sample, taken := manager.carry(manager.active, manager.sessions,
		Statistics{SentBytes: 10, ReceivedBytes: 20, SelectorSentBytes: 4, SelectorReceivedBytes: 5})

	if !taken {
		t.Fatal("the sample of the running engine was dropped")
	}
	want := Statistics{SentBytes: 110, ReceivedBytes: 920, SelectorSentBytes: 44, SelectorReceivedBytes: 505}
	if sample != want {
		t.Errorf("sample = %+v, want %+v", sample, want)
	}
}
