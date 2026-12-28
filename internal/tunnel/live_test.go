package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"verqis-service/internal/clienttest"
	"verqis-service/internal/flowcond"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/netid"
	"verqis-service/internal/netrules"
	"verqis-service/internal/parktest"
	"verqis-service/internal/within"

	"verqis.local/pqpsk"
	"verqis.local/wgextras"
)

// liveConfig is a session's config with the parts a live change may touch.
func liveConfig(apps, mode, rules, mtu, digest string) []byte {
	return fmt.Appendf(nil, `{
		"protocol": "awg",
		"awg_config_data": {"mtu": %q},
		"appSplitTunnelType": %s,
		"splitTunnelApps": %s,
		"domainRules": %s,
		"sessionConfigDigest": %q
	}`, mtu, mode, apps, rules, digest)
}

const (
	bankOnly = `["C:\\Bank\\bank.exe"]`
	chatOnly = `["C:\\Chat\\chat.exe"]`
	noRules  = `[]`
	oneRule  = `[{"kind":"zone","value":"example.ru","direction":"bypass"}]`
	twoRules = `[{"kind":"zone","value":"example.ru","direction":"bypass"},{"kind":"zone","value":"example.com","direction":"bypass"}]`
)

func TestOnlyTheListsOfASessionChangeWhileItIsUp(t *testing.T) {
	running := liveConfig(bankOnly, "1", noRules, "1280", "a")
	for _, test := range []struct {
		name string
		next []byte
		want liveChange
		live bool
	}{
		{"programs", liveConfig(chatOnly, "1", noRules, "1280", "b"), liveChange{apps: true}, true},
		{"rules", liveConfig(bankOnly, "1", oneRule, "1280", "b"), liveChange{rules: true}, true},
		{"programs without internet", bytes.Replace(liveConfig(bankOnly, "1", noRules, "1280", "b"),
			[]byte(`"protocol"`), []byte(`"blockedApps": ["C:/Games/game.exe"], "protocol"`), 1),
			liveChange{blockedApps: true}, true},
		{"a program let through for a while", bytes.Replace(liveConfig(bankOnly, "1", noRules, "1280", "b"),
			[]byte(`"protocol"`), []byte(`"blockedAppsUntil": {"C:/Games/game.exe": 1800000000000}, "protocol"`), 1),
			liveChange{blockedApps: true}, true},
		{"the mode of the list", liveConfig(bankOnly, "2", noRules, "1280", "b"), liveChange{}, false},
		{"the mode of the site list", bytes.Replace(liveConfig(bankOnly, "1", noRules, "1280", "b"),
			[]byte(`"protocol"`), []byte(`"splitTunnelType": 1, "protocol"`), 1),
			liveChange{sites: true}, true},
		{"the default direction", bytes.Replace(liveConfig(bankOnly, "1", noRules, "1280", "b"),
			[]byte(`"protocol"`), []byte(`"splitTunnelDefault": "bypass", "protocol"`), 1),
			liveChange{rules: true}, true},
		{"a list emptied", liveConfig(`[]`, "1", noRules, "1280", "b"), liveChange{}, false},
		{"the size of the server", liveConfig(bankOnly, "1", noRules, "1420", "b"), liveChange{size: true}, true},
		{"the size left to the uplink", bytes.Replace(liveConfig(bankOnly, "1", noRules, "1280", "b"),
			[]byte(`"mtu": "1280"`), nil, 1), liveChange{size: true}, true},
		{"the client half of the server", bytes.Replace(liveConfig(bankOnly, "1", noRules, "1420", "b"),
			[]byte(`"mtu"`), []byte(`"client_ip": "10.9.0.5", "mtu"`), 1), liveChange{server: true}, true},
		{"the size beside another resolver", bytes.Replace(liveConfig(bankOnly, "1", noRules, "1420", "b"),
			[]byte(`"protocol"`), []byte(`"dns1": "8.8.8.8", "protocol"`), 1), liveChange{server: true}, true},
		{"the plan of the DPI bypass", bytes.Replace(liveConfig(bankOnly, "1", noRules, "1280", "b"),
			[]byte(`"protocol"`), []byte(`"dpiEngine": {"profiles": []}, "protocol"`), 1),
			liveChange{bypass: true}, true},
		{"the name of the server", bytes.Replace(liveConfig(bankOnly, "1", noRules, "1280", "b"),
			[]byte(`"protocol"`), []byte(`"description": "Home", "protocol"`), 1),
			liveChange{}, true},
		{"the terms the client fixed", bytes.Replace(liveConfig(bankOnly, "1", noRules, "1280", "b"),
			[]byte(`"protocol"`), []byte(`"sessionTerms": {"endpointPort": 51830}, "protocol"`), 1),
			liveChange{}, true},
		{"names the server catches in the open", bytes.Replace(liveConfig(bankOnly, "1", noRules, "1280", "b"),
			[]byte(`"protocol"`), []byte(`"plainDnsNames": ["chatgpt.com"], "protocol"`), 1),
			liveChange{server: true}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			change, live := liveChangeBetween(mustDecode(t, running), mustDecode(t, test.next))
			if live != test.live || change != test.want {
				t.Errorf("got %+v, %v; want %+v, %v", change, live, test.want, test.live)
			}
		})
	}
}

func TestAnotherServerUnderTheSameEngineIsALiveChange(t *testing.T) {
	server := func(host, dns, mtu string) []byte {
		return fmt.Appendf(nil, `{
			"protocol": "xray",
			"hostName": %q,
			"sessionServerId": %q,
			"dns1": %q,
			"mtu": %q,
			"xray_config_data": {"config": %q},
			"reconnectOnNetworkChange": true
		}`, host, host, dns, mtu, host)
	}
	running := server("a.example", "1.1.1.1", "1280")
	for _, test := range []struct {
		name string
		next []byte
		want liveChange
		live bool
	}{
		{"another server", server("b.example", "8.8.8.8", "1280"), liveChange{server: true, document: true}, true},
		{"another engine", bytes.Replace(server("b.example", "1.1.1.1", "1280"), []byte(`"xray"`), []byte(`"awg"`), 1), liveChange{}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			change, live := liveChangeBetween(mustDecode(t, running), mustDecode(t, test.next))
			if live != test.live || change != test.want {
				t.Errorf("got %+v, %v; want %+v, %v", change, live, test.want, test.live)
			}
		})
	}
}

func TestTheClientHalfOfAnotherWireGuardServerIsALiveChange(t *testing.T) {
	for _, protocol := range []string{"awg", "wireguard"} {
		t.Run(protocol, func(t *testing.T) {
			server := func(host, address string) []byte {
				return fmt.Appendf(nil, `{"protocol":%q,"hostName":%q,"%s_config_data":{"client_ip":%q}}`,
					protocol, host, protocol, address)
			}
			change, live := liveChangeBetween(mustDecode(t, server("a.example", "10.8.1.2")), mustDecode(t, server("b.example", "10.9.0.5")))
			if !live || change != (liveChange{server: true}) {
				t.Errorf("got %+v, %v; want another server, live", change, live)
			}
		})
	}
}

func TestHoppingAndCoverReachASessionWithOrWithoutAnotherServer(t *testing.T) {
	config := func(host, extras string) []byte {
		return fmt.Appendf(nil, `{"protocol":"awg","hostName":%q,"awg_config_data":{"client_ip":"10.8.1.2"}%s}`,
			host, extras)
	}
	const (
		band    = `,"portHopping":{"from":51000,"to":51100,"minPeriod":30,"maxPeriod":60,"settleFor":10}`
		another = `,"portHopping":{"from":40000,"to":40100,"minPeriod":30,"maxPeriod":60,"settleFor":10}`
		cover   = `,"trafficCover":{"mode":"quiet"}`
	)
	running := config("a.example", band)
	for _, test := range []struct {
		name string
		next []byte
		want liveChange
	}{
		{"another band", config("a.example", another), liveChange{extras: true}},
		{"cover turned on", config("a.example", band+cover), liveChange{extras: true}},
		{"another server with another band", config("b.example", another), liveChange{server: true, extras: true}},
		{"another server with another post-quantum peer",
			config("b.example", band+`,"pqPsk":{"address":"10.9.0.1","port":8443}`), liveChange{server: true}},
		{"another server with another tunnel network",
			config("b.example", band+`,"tunnelSubnets":["10.9.0.0/24"],"keptResolvers":[]`), liveChange{server: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			change, live := liveChangeBetween(mustDecode(t, running), mustDecode(t, test.next))
			if !live || change != test.want {
				t.Errorf("got %+v, %v; want %+v, live", change, live, test.want)
			}
		})
	}
}

// The client sends the hopping alone. A restart raises the session from the
// config the service holds.
func TestHoppingChangedLiveIsWhatARestartRaises(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.config = []byte(`{"protocol":"awg","hostName":"a.example",` +
		`"portHopping":{"from":51000,"to":51100,"minPeriod":30,"maxPeriod":60,"settleFor":10}}`)
	manager.active = &standing{state: StateConnected}
	another := wgextras.HopPlanOf(40000, 40100, 25, 70, 10)

	manager.SetPortHopping(another)

	if plan := HopPlanFrom(manager.config); plan != another {
		t.Errorf("a restart would hop by %+v, want %+v", plan, another)
	}
	if !bytes.Contains(manager.config, []byte(`"hostName":"a.example"`)) {
		t.Errorf("the rest of the config became %s", manager.config)
	}

	manager.SetPortHopping(wgextras.HopPlan{})

	if plan := HopPlanFrom(manager.config); plan.Valid() {
		t.Errorf("a restart would hop by %+v after hopping stopped", plan)
	}
}

func TestHoppingChangedWhileAStartWaitsIsWhatTheNetworkRaises(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	raised := make(chan []byte, 1)
	manager.startUnattended = func(raw []byte, _ startOrigin, _ int) error {
		raised <- raw
		return nil
	}
	waiting := `{"protocol":"awg","hostName":"198.51.100.7","awg_config_data":{},"waitForNetwork":true,` +
		`"portHopping":{"from":51000,"to":51100,"minPeriod":30,"maxPeriod":60,"settleFor":10}}`
	if err := manager.start([]byte(waiting), originAsked, manager.stopCount()); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}
	another := wgextras.HopPlanOf(40000, 40100, 25, 70, 10)

	manager.SetPortHopping(another)
	standIn(manager, otherNetwork)
	manager.onNetworkSettled()

	select {
	case raw := <-raised:
		if plan := HopPlanFrom(raw); plan != another {
			t.Errorf("the held start hops by %+v, want %+v", plan, another)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the start was not raised once the network arrived")
	}
}

func TestHoppingChangedAfterTheReleaseIsWhatTheReleasedStartClaims(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	released, door := make(chan struct{}), make(chan struct{})
	claimed := make(chan []byte, 2)
	var calls int
	manager.startUnattended = func(raw []byte, origin startOrigin, token int) error {
		if calls++; calls == 1 {
			close(released)
			<-door
		}
		_, err := manager.beginStart(newStandingBackend(StateDisconnected), termsOf(raw), origin, token)
		if err == nil {
			claimed <- raw
		}
		return err
	}
	waiting := `{"protocol":"awg","hostName":"198.51.100.7","awg_config_data":{},"waitForNetwork":true,` +
		`"portHopping":{"from":51000,"to":51100,"minPeriod":30,"maxPeriod":60,"settleFor":10}}`
	if err := manager.start([]byte(waiting), originAsked, manager.stopCount()); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}
	standIn(manager, otherNetwork)
	manager.onNetworkSettled()
	within.Receive(t, released, "the first start reaching its door")
	another := wgextras.HopPlanOf(40000, 40100, 25, 70, 10)

	manager.SetPortHopping(another)
	close(door)

	select {
	case raw := <-claimed:
		if plan := HopPlanFrom(raw); plan != another {
			t.Errorf("the released start hops by %+v, want %+v", plan, another)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the released start never claimed the session")
	}
	manager.mutex.Lock()
	config := manager.config
	manager.mutex.Unlock()
	if plan := HopPlanFrom(config); plan != another {
		t.Errorf("a restart would hop by %+v, want %+v", plan, another)
	}
}

// takingHops is [taking] that remembers the band it was last told to hop.
type takingHops struct {
	taking
	plan wgextras.HopPlan
}

func (b *takingHops) setHopPlan(plan wgextras.HopPlan) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.plan = plan
}

func TestHoppingChangedDuringALiveChangeLeavesItTaken(t *testing.T) {
	backend := &takingHops{taking: taking{
		standing: standing{state: StateConnected}, entered: make(chan struct{}), held: make(chan struct{}),
	}}
	manager := liveManager(t, backend, liveConfig(bankOnly, "1", noRules, "1280", "a"))
	another := wgextras.HopPlanOf(40000, 40100, 25, 70, 10)

	answered := make(chan bool)
	go func() {
		taken, _ := applied(manager.Reconfigure(liveConfig(bankOnly, "1", oneRule, "1280", "b")))
		answered <- taken
	}()
	within.Receive(t, backend.entered, "the backend taking the change")
	hopped := make(chan struct{})
	go func() {
		defer close(hopped)
		manager.SetPortHopping(another)
	}()
	parktest.Wait(t, "(*Manager).SetPortHopping(", hopped)
	close(backend.held)
	if !within.Receive(t, answered, "the answer to the change") {
		t.Fatal("a change the backend took was disowned")
	}
	within.Receive(t, hopped, "the port hopping returning")

	if digest := manager.Snapshot().Session.ConfigDigest; digest != "b" {
		t.Errorf("the session names digest %q, want b", digest)
	}
	manager.mutex.Lock()
	config := manager.config
	manager.mutex.Unlock()
	if plan := HopPlanFrom(config); plan != another {
		t.Errorf("a restart would hop by %+v, want %+v", plan, another)
	}
	backend.mutex.Lock()
	plan := backend.plan
	backend.mutex.Unlock()
	if plan != another {
		t.Errorf("the session hops %+v, want %+v", plan, another)
	}
}

func TestASessionTakesTheBandItsConfigNames(t *testing.T) {
	controller := &Controller{hopper: wgextras.NewHopper()}
	raw := []byte(`{"protocol":"awg","portHopping":{"from":51000,"to":51100,"minPeriod":30,"maxPeriod":60,"settleFor":10}}`)

	taken, err := applied(controller.reconfigure(context.Background(), raw, liveChange{extras: true}))
	if !taken || err != nil {
		t.Fatalf("reconfigure = %v, %v", taken, err)
	}
	if want := HopPlanFrom(raw); controller.hopPlan != want || !want.Valid() {
		t.Errorf("the session hops %+v, want %+v", controller.hopPlan, want)
	}
}

// liveManager is up on [backend] with [raw], its files kept in a test directory.
func liveManager(t *testing.T, backend backend, raw []byte) *Manager {
	t.Helper()
	manager, _ := pausedManager(t, killswitch.Off)
	data := t.TempDir()
	manager.rulesStore = netrules.NewStore(networkRulesPath(data))
	manager.lastSession = newConfigStore(lastSessionPath(data))
	manager.active = backend
	manager.config = raw
	return manager
}

func TestASessionTakesANewListOfProgramsAndNamesItsDigest(t *testing.T) {
	manager := liveManager(t, &standing{state: StateConnected},
		liveConfig(bankOnly, "1", noRules, "1280", "a"))

	taken, err := applied(manager.Reconfigure(liveConfig(chatOnly, "1", noRules, "1280", "b")))
	if err != nil || !taken {
		t.Fatalf("a new list was not taken: %v, %v", taken, err)
	}
	if digest := manager.Snapshot().Session.ConfigDigest; digest != "b" {
		t.Errorf("the session names digest %q, want b", digest)
	}
}

// apart takes another server and new lists one after the other, and refuses the lists it is told to.
type apart struct {
	*standing
	refusesLists bool
	failsLists   bool
	// keepsServer refuses the way back to the server it left.
	keepsServer bool
	given       []liveChange
}

func (b *apart) listsWait(_, _ map[string]any) (LiveWait, error) {
	if b.refusesLists {
		return WaitsNameRefusal, nil
	}
	return "", nil
}

func (b *apart) reconfigure(_ context.Context, _ []byte, change liveChange) (LiveAnswer, error) {
	b.given = append(b.given, change)
	switch {
	case change.server && (change.rules || change.sites):
		return waits(WaitsServer), nil
	case change.server && b.keepsServer && len(b.given) > 1:
		return waits(WaitsServer), nil
	case change.server:
		return LiveAnswer{Applied: true, FlowsDropped: true}, nil
	case b.failsLists && change.rules:
		return LiveAnswer{}, errors.New("the adapter is gone")
	}
	return LiveAnswer{Applied: true}, nil
}

// withResolver is a live config under [resolver], with one more rule.
func withResolver(resolver, digest string) []byte {
	return bytes.Replace(liveConfig(bankOnly, "1", oneRule, "1280", digest),
		[]byte(`"protocol"`), fmt.Appendf(nil, `"dns1": %q, "protocol"`, resolver), 1)
}

func resolverIn(raw []byte) string {
	document, _ := jsondoc.Decode(raw)
	return jsondoc.Field(document, "dns1")
}

func TestAnotherResolverAndNewListsAreTakenOneAfterTheOther(t *testing.T) {
	backend := &apart{standing: &standing{state: StateConnected}}
	manager := liveManager(t, backend, liveConfig(bankOnly, "1", noRules, "1280", "a"))

	answer, err := manager.Reconfigure(withResolver("172.29.172.254", "b"))

	if want := (LiveAnswer{Applied: true, FlowsDropped: true}); err != nil || answer != want {
		t.Fatalf("answered %+v, %v; want %+v", answer, err, want)
	}
	if len(backend.given) != 2 || !backend.given[0].server || backend.given[0].rules ||
		backend.given[1].server || !backend.given[1].rules {
		t.Errorf("the engine was given %+v", backend.given)
	}
	if digest := manager.Snapshot().Session.ConfigDigest; digest != "b" {
		t.Errorf("the session names digest %q, want b", digest)
	}
	if resolver := resolverIn(manager.config); resolver != "172.29.172.254" {
		t.Errorf("the session is written down on resolver %q", resolver)
	}
}

func TestAnotherSizeAndNewListsAreTakenOneAfterTheOther(t *testing.T) {
	backend := &apart{standing: &standing{state: StateConnected}}
	manager := liveManager(t, backend, liveConfig(bankOnly, "1", noRules, "1280", "a"))

	answer, err := manager.Reconfigure(liveConfig(bankOnly, "1", oneRule, "1420", "b"))

	if want := (LiveAnswer{Applied: true}); err != nil || answer != want {
		t.Fatalf("answered %+v, %v; want %+v", answer, err, want)
	}
	if want := []liveChange{{size: true}, {rules: true}}; !slices.Equal(backend.given, want) {
		t.Errorf("the engine was given %+v, want %+v", backend.given, want)
	}
}

func TestAnotherResolverIsNotTakenWithoutTheListsBesideIt(t *testing.T) {
	running := liveConfig(bankOnly, "1", noRules, "1280", "a")
	for name, test := range map[string]struct {
		backend *apart
		want    LiveAnswer
		given   int
		fails   bool
		raised  bool
	}{
		"the lists wait":                    {&apart{refusesLists: true}, waits(WaitsNameRefusal), 0, false, false},
		"the lists fail":                    {&apart{failsLists: true}, LiveAnswer{}, 3, true, false},
		"the lists fail and it stays there": {&apart{failsLists: true, keepsServer: true}, LiveAnswer{}, 3, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			test.backend.standing = &standing{state: StateConnected}
			manager := liveManager(t, test.backend, running)
			raised := make(chan []byte, 1)
			manager.startUnattended = func(raw []byte, _ startOrigin, _ int) error {
				raised <- raw
				return nil
			}

			answer, err := manager.Reconfigure(withResolver("172.29.172.254", "b"))

			if (err != nil) != test.fails || answer != test.want || len(test.backend.given) != test.given {
				t.Errorf("answered %+v, %v after %+v", answer, err, test.backend.given)
			}
			manager.mutex.Lock()
			config := manager.config
			manager.mutex.Unlock()
			if !bytes.Equal(config, running) {
				t.Errorf("the session is written down as %s", config)
			}
			if test.raised {
				if raw := within.Receive(t, raised, "the raise on the config it ran"); !bytes.Equal(raw, running) {
					t.Errorf("raised %s", raw)
				}
			}
		})
	}
}

func TestListsThatWaitAreNamedBeforeTheServerMoves(t *testing.T) {
	document := func(rules ...string) map[string]any { return mustDecode(t, []byte(withNames("tunnel", rules...))) }
	between := document(rule("zone", "ru", "bypass"))
	controller := &Controller{routing: nameRoutingOf(between)}

	for _, test := range []struct {
		next map[string]any
		want LiveWait
	}{
		{document(rule("zone", "ru", "bypass"), rule("zone", "ads.example", "block")), WaitsNameRefusal},
		{document(rule("zone", "example.org", "bypass")), ""},
	} {
		if wait, err := controller.listsWait(between, test.next); err != nil || wait != test.want {
			t.Errorf("waits %q, %v; want %q", wait, err, test.want)
		}
	}
}

func TestARenamedServerIsTakenWithoutTheEngine(t *testing.T) {
	named := func(name, digest string) []byte {
		return bytes.Replace(liveConfig(bankOnly, "1", noRules, "1280", digest),
			[]byte(`"protocol"`), []byte(`"description": "`+name+`", "protocol"`), 1)
	}
	manager := liveManager(t, &standing{state: StateConnected}, named("Home", "a"))

	answer, err := manager.Reconfigure(named("Office", "b"))
	if err != nil || !answer.Applied || answer.FlowsDropped {
		t.Fatalf("a new name was answered %+v, %v", answer, err)
	}
	if session := manager.Snapshot().Session; session.Description != "Office" || session.ConfigDigest != "b" {
		t.Errorf("the session names %q with digest %q, want Office and b", session.Description, session.ConfigDigest)
	}
}

func TestAChangeTheBackendRefusesLeavesTheSessionAsItWas(t *testing.T) {
	running := liveConfig(bankOnly, "1", noRules, "1280", "a")
	manager := liveManager(t, &standing{state: StateConnected}, running)

	taken, err := applied(manager.Reconfigure(liveConfig(bankOnly, "1", oneRule, "1280", "b")))
	if err != nil || taken {
		t.Fatalf("a refused change was taken: %v, %v", taken, err)
	}
	if digest := manager.Snapshot().Session.ConfigDigest; digest != "a" {
		t.Errorf("the session names digest %q, want a", digest)
	}
}

// The window that did not raise the session reads its resolver from here, so a
// server taken live is named and one refused is not.
func TestTheSessionNamesTheResolverOfTheServerItStandsOn(t *testing.T) {
	server := func(dns string) []byte {
		return fmt.Appendf(nil, `{"protocol": "awg", "dns1": %q, "dnsTransport": "tls",
			"awg_config_data": {"allowed_ips": ["0.0.0.0/0"]}}`, dns)
	}
	held := make(chan struct{})
	close(held)
	for name, test := range map[string]struct {
		backend backend
		want    string
	}{
		"taken":   {&taking{standing: standing{state: StateConnected}, entered: make(chan struct{}), held: held}, "8.8.8.8"},
		"refused": {&standing{state: StateConnected}, "1.1.1.1"},
	} {
		t.Run(name, func(t *testing.T) {
			manager := liveManager(t, test.backend, server("1.1.1.1"))
			if _, err := manager.Reconfigure(server("8.8.8.8")); err != nil {
				t.Fatalf("the change failed: %v", err)
			}
			if got := manager.Snapshot().Session.Resolver.Address; got != test.want {
				t.Errorf("the session names %q, want %q", got, test.want)
			}
		})
	}
}

// stranded fails every change and cannot undo it.
type stranded struct{ standing }

func (b *stranded) reconfigure(context.Context, []byte, liveChange) (LiveAnswer, error) {
	return LiveAnswer{}, fmt.Errorf("the adapter took half: %w", errNotPutBack)
}

func TestAChangeThatCouldNotBeUndoneRaisesTheSessionAgainOnItsOwnConfig(t *testing.T) {
	running := liveConfig(bankOnly, "1", noRules, "1280", "a")
	manager := liveManager(t, &stranded{standing{state: StateConnected}}, running)
	raised := make(chan []byte, 1)
	manager.startUnattended = func(raw []byte, _ startOrigin, _ int) error {
		raised <- raw
		return nil
	}

	if taken, err := applied(manager.Reconfigure(liveConfig(bankOnly, "1", oneRule, "1280", "b"))); taken || err == nil {
		t.Fatalf("a change that could not be undone answered %v, %v", taken, err)
	}

	select {
	case raw := <-raised:
		if !bytes.Equal(raw, running) {
			t.Errorf("raised %s, want the config the session ran", raw)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the session part on each server was left standing")
	}
}

// taking takes every change it is given, holding the first until [held] closes.
type taking struct {
	standing
	entered, held chan struct{}

	mutex sync.Mutex
	calls int
	last  []byte
}

func (b *taking) reconfigure(_ context.Context, raw []byte, _ liveChange) (LiveAnswer, error) {
	b.mutex.Lock()
	first := b.calls == 0
	b.calls++
	b.mutex.Unlock()
	if first {
		close(b.entered)
		<-b.held
	}
	b.mutex.Lock()
	b.last = raw
	b.mutex.Unlock()
	return LiveAnswer{Applied: true}, nil
}

func TestTwoChangesAtOnceLeaveTheSessionOnTheConfigItRuns(t *testing.T) {
	backend := &taking{standing: standing{state: StateConnected}, entered: make(chan struct{}), held: make(chan struct{})}
	manager := liveManager(t, backend, liveConfig(bankOnly, "1", noRules, "1280", "a"))

	first, second := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(first)
		_, _ = manager.Reconfigure(liveConfig(bankOnly, "1", oneRule, "1280", "b"))
	}()
	within.Receive(t, backend.entered, "the backend taking the first change")
	go func() {
		defer close(second)
		_, _ = manager.Reconfigure(liveConfig(bankOnly, "1", twoRules, "1280", "c"))
	}()
	parktest.Wait(t, "(*Manager).reconfigureFrom(", second)
	close(backend.held)
	within.Receive(t, first, "the first change returning")
	within.Receive(t, second, "the second change returning")

	manager.mutex.Lock()
	config := manager.config
	manager.mutex.Unlock()
	if !bytes.Equal(config, backend.last) {
		t.Errorf("the manager holds %s, the backend runs %s", config, backend.last)
	}
}

func TestAChangeTakenByASessionRaisedAgainMeanwhileIsNotKept(t *testing.T) {
	running := liveConfig(bankOnly, "1", noRules, "1280", "a")
	backend := &taking{standing: standing{state: StateConnected}, entered: make(chan struct{}), held: make(chan struct{})}
	manager := liveManager(t, backend, running)

	answered := make(chan bool)
	go func() {
		taken, _ := applied(manager.Reconfigure(liveConfig(bankOnly, "1", oneRule, "1280", "b")))
		answered <- taken
	}()
	within.Receive(t, backend.entered, "the backend taking the change")
	backend.set(StateDisconnected)
	claim, err := manager.beginStart(backend, termsOf(running), originAsked, manager.stopCount())
	if err != nil {
		t.Fatalf("the session was not raised again: %v", err)
	}
	manager.endStart(true, claim)
	backend.set(StateConnected)
	close(backend.held)

	if within.Receive(t, answered, "the answer to the change") {
		t.Error("a change made to the session before it was raised again was taken")
	}
	if digest := manager.Snapshot().Session.ConfigDigest; digest != "a" {
		t.Errorf("the session names digest %q, want a", digest)
	}
}

func TestASessionNotUpTakesNothing(t *testing.T) {
	manager := liveManager(t, &standing{state: StateConnecting},
		liveConfig(bankOnly, "1", noRules, "1280", "a"))

	if taken, _ := applied(manager.Reconfigure(liveConfig(chatOnly, "1", noRules, "1280", "b"))); taken {
		t.Error("a session still connecting took a new config")
	}
}

func TestEveryRuleButARefusedNameIsTakenWhileUp(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16"}, "cn": {"1.0.1.0/24"}})
	running := routingOf([]byte(withNames("tunnel", rule("zone", "example.ru", "bypass"))))
	for _, test := range []struct {
		name string
		next string
		live bool
	}{
		{"another name", withNames("tunnel",
			rule("zone", "example.ru", "bypass"), rule("domain", "shop.example.com", "bypass")), true},
		{"a country", withNames("tunnel",
			rule("zone", "example.ru", "bypass"), rule("geoip", "ru", "bypass")), true},
		{"a refused address", withNames("tunnel",
			rule("zone", "example.ru", "bypass"), rule("ip", "198.51.100.7", "block")), true},
		{"a refused country", withNames("tunnel",
			rule("zone", "example.ru", "bypass"), rule("geoip", "cn", "block")), true},
		{"a refused name", withNames("tunnel",
			rule("zone", "example.ru", "bypass"), rule("zone", "ads.example.com", "block")), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if live := onlyListsDiffer(running, routingOf([]byte(test.next))); live != test.live {
				t.Errorf("taken while up: %v, want %v", live, test.live)
			}
		})
	}
}

// excluding is a config that sends [sites] past the tunnel beside the local
// network, which makes the routes the session's own.
func excluding(sites string) string {
	return strings.Replace(
		awgClientJSON(),
		`"config_version": 0,`,
		`"config_version": 0,
		 "bypassLocalNetwork": true,
		 "splitTunnelType": 2,
		 "splitTunnelSites": [`+sites+`],`,
		1,
	)
}

func TestNewSitesAreTakenWhileUp(t *testing.T) {
	for _, test := range []struct {
		name          string
		running, next string
	}{
		{"beside the local network",
			excluding(`"172.16.0.0/12", "203.0.113.0/24"`), excluding(`"172.16.0.0/12", "198.51.100.0/24"`)},
		{"excluded alone", withSplit(2, `"203.0.113.0/24"`), withSplit(2, `"198.51.100.0/24"`)},
		{"included alone", withSplit(1, `"203.0.113.0/24"`), withSplit(1, `"198.51.100.0/24"`)},
	} {
		t.Run(test.name, func(t *testing.T) {
			running := routingOf([]byte(test.running))
			next := routingOf([]byte(test.next))

			if !running.OwnsRoutes() {
				t.Fatal("the routes were left to the tunnel service")
			}
			if !onlyListsDiffer(running, next) {
				t.Error("a new site was left to a restart")
			}
			if !setsMove(tableOf(test.running), tableOf(test.next)) {
				t.Error("the tunnel's routes did not move with the sites")
			}
		})
	}
}

// A list turned on owns the routes while still empty, so its first site and its
// last move them as any other does. A session keeps routes it owns once the list
// is off, and only one raised without them waits for a restart to own them.
func TestTheFirstSiteAndTheLastAreTakenWhileUp(t *testing.T) {
	empty, one, off := withSplit(2, ``), withSplit(2, `"203.0.113.0/24"`), withSplit(0, `"203.0.113.0/24"`)
	for _, test := range []struct {
		name          string
		running, next string
		wait          LiveWait
	}{
		{"the first", empty, one, ""},
		{"the last", one, empty, ""},
		{"the list turned off", one, off, ""},
		{"the list turned on", off, one, WaitsRulesSwitch},
	} {
		t.Run(test.name, func(t *testing.T) {
			running := routingOf([]byte(test.running))
			document := mustDecode(t, []byte(test.next))
			next := must(routingWithCountriesUnder(document, running.OwnsRoutes()))
			if wait := listsWait(running, next); wait != test.wait {
				t.Fatalf("waits for %q, want %q", wait, test.wait)
			}
			if test.wait != "" {
				return
			}
			following := routeTableOf(document, next)
			if !setsMove(tableOf(test.running), following) {
				t.Error("the tunnel's routes did not move with the list")
			}
			if !next.GuardsNames() {
				t.Error("names went unguarded under the routes the session still owns")
			}
		})
	}
}

func TestTheRoutesKeptPastTheListCarryEverything(t *testing.T) {
	kept := must(routingWithCountriesUnder(mustDecode(t, []byte(withSplit(0, ``))), true))

	if !kept.OwnsRoutes() {
		t.Fatal("the session gave its routes back to the tunnel service")
	}
	if !slices.Contains(kept.TunnelPrefixes, netip.MustParsePrefix("0.0.0.0/0")) {
		t.Errorf("the tunnel's routes are %v", kept.TunnelPrefixes)
	}
	if fresh := routingOf([]byte(withSplit(0, ``))); fresh.OwnsRoutes() {
		t.Error("a session raised on it owns routes nothing asks for")
	}
}

func TestARefusedChangeNamesWhatItWaitsFor(t *testing.T) {
	running := withNames("tunnel", rule("zone", "example.ru", "bypass"))
	for _, test := range []struct {
		name string
		next string
		want LiveWait
	}{
		{"the local network", strings.Replace(running, `"config_version": 0,`,
			`"config_version": 0, "bypassLocalNetwork": true,`, 1), WaitsLocalNetwork},
		{"the resolvers' transport", strings.Replace(running, `"config_version": 0,`,
			`"config_version": 0, "dnsTransport": "doh",`, 1), WaitsDNS},
		{"the mode of the programs", strings.Replace(running, `"config_version": 0,`,
			`"config_version": 0, "appSplitTunnelType": 1, "splitTunnelApps": ["C:/Bank/bank.exe"],`, 1), WaitsAppMode},
		{"a key nobody named", strings.Replace(running, `"config_version": 0,`,
			`"config_version": 0, "somethingNew": true,`, 1), WaitsOther},
		{"two at once", strings.Replace(running, `"config_version": 0,`,
			`"config_version": 0, "dnsTransport": "doh", "bypassLocalNetwork": true,`, 1), WaitsLocalNetwork},
		{"a key written as nothing", strings.Replace(running, `"config_version": 0,`,
			`"config_version": 0, "dnsTransport": null,`, 1), WaitsOther},
	} {
		t.Run(test.name, func(t *testing.T) {
			before, after := mustDecode(t, []byte(running)), mustDecode(t, []byte(test.next))
			if _, live := liveChangeBetween(before, after); live {
				t.Fatal("the session took it")
			}
			if wait := waitingFor(before, after); wait != test.want {
				t.Errorf("waits for %q, want %q", wait, test.want)
			}
		})
	}
	refused := withNames("tunnel", rule("zone", "example.ru", "bypass"), rule("zone", "ads.example.com", "block"))
	if wait := listsWait(routingOf([]byte(running)), routingOf([]byte(refused))); wait != WaitsNameRefusal {
		t.Errorf("a refused name waits for %q", wait)
	}
}

// The words the Android client answers with. Skipped without the client checkout.
const liveWaitsPath = "../../../verqis-client/android/protocolApi/src/test/resources/live_waits.json"

func TestTheReasonsAreTheOnesAndroidGives(t *testing.T) {
	var shared struct {
		Order []LiveWait          `json:"order"`
		Keys  map[string]LiveWait `json:"keys"`
	}
	clienttest.Cases(t, liveWaitsPath, &shared)
	if !slices.Equal(shared.Order, liveWaits) {
		t.Errorf("the order is %v here and %v on Android", liveWaits, shared.Order)
	}
	if !maps.Equal(shared.Keys, waitingKeys) {
		t.Errorf("the keys are %v here and %v on Android", waitingKeys, shared.Keys)
	}
}

func TestTheListTurnedAroundIsTakenWhileUp(t *testing.T) {
	running := listing(2, `"203.0.113.0/24"`, "tunnel")
	next := listing(1, `"198.51.100.0/24"`, "bypass")

	if !onlyListsDiffer(routingOf([]byte(running)), routingOf([]byte(next))) {
		t.Fatal("another default was left to a restart")
	}
	following := tableOf(next)
	if !setsMove(tableOf(running), following) {
		t.Fatal("the routes stayed where the default was")
	}
	if !slices.Equal(following.allowed, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}) {
		t.Errorf("the peer accepts %v", following.allowed)
	}
}

// listing is a config whose [sites] go by [mode] without the local network, the
// name rules [rules] beside them.
func listing(mode int, sites, defaultDirection string, rules ...string) string {
	return strings.Replace(
		withNames(defaultDirection, rules...),
		`"config_version": 0,`,
		`"config_version": 0,
		 "splitTunnelType": `+itoa(mode)+`,
		 "splitTunnelSites": [`+sites+`],`,
		1,
	)
}

// tableOf is the session's route table as the controller keeps it.
func tableOf(document string) routeTable {
	decoded, _ := jsondoc.Decode([]byte(document))
	return routeTableOf(decoded, must(routingWithCountriesOf(decoded)))
}

func TestACountryMovesTheRoutesWhileUp(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16"}})
	running := listing(2, `"203.0.113.0/24"`, "tunnel")
	next := listing(2, `"203.0.113.0/24"`, "tunnel", rule("geoip", "ru", "bypass"))

	if !onlyListsDiffer(routingOf([]byte(running)), routingOf([]byte(next))) {
		t.Fatal("a new country was left to a restart")
	}
	following := tableOf(next)
	if !setsMove(tableOf(running), following) {
		t.Error("the routes stayed where the country was not")
	}
	if !slices.Contains(following.routing.BypassPrefixes, netip.MustParsePrefix("5.8.0.0/16")) {
		t.Errorf("the country is not carried past the tunnel: %v", following.routing.BypassPrefixes)
	}
}

func TestANewNameRuleAloneMovesNothing(t *testing.T) {
	running := listing(2, `"203.0.113.0/24"`, "tunnel", rule("zone", "example.ru", "bypass"))
	next := listing(2, `"203.0.113.0/24"`, "tunnel",
		rule("zone", "example.ru", "bypass"), rule("domain", "shop.example.com", "bypass"))

	if setsMove(tableOf(running), tableOf(next)) {
		t.Error("a name rule moved the peer or the routes")
	}
}

// A name answered into an including list needs the peer to accept everything, or
// its packets are dropped silently.
func TestTheFirstNameIntoAnIncludingListOpensThePeer(t *testing.T) {
	running := listing(1, `"203.0.113.0/24"`, "bypass", rule("zone", "example.ru", "bypass"))
	next := listing(1, `"203.0.113.0/24"`, "bypass",
		rule("zone", "example.ru", "bypass"), rule("zone", "example.com", "tunnel"))

	if !onlyListsDiffer(routingOf([]byte(running)), routingOf([]byte(next))) {
		t.Fatal("a name into the tunnel was left to a restart")
	}
	following := tableOf(next)
	if !setsMove(tableOf(running), following) {
		t.Fatal("the peer kept accepting the list alone")
	}
	if !slices.Contains(following.allowed, netip.MustParsePrefix("0.0.0.0/0")) {
		t.Errorf("the peer accepts %v", following.allowed)
	}
}

// onLists is a session holding the lists of [document] on an adapter no machine has.
func onLists(document string) *Controller {
	return &Controller{generation: 1, luid: 7, routing: routingOf([]byte(document)), table: tableOf(document)}
}

func TestSitesThatLeaveThePeerNothingAreRefusedBeforeAnythingMoves(t *testing.T) {
	controller := onLists(listing(2, `"203.0.113.0/24"`, "tunnel"))
	before := controller.table

	wait, err := controller.takeLists([]byte(listing(2, `"0.0.0.0/0", "::/0"`, "tunnel")), liveChange{sites: true})

	if wait != WaitsOther || !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("waits for %q with %v, want the sites refused", wait, err)
	}
	if !reflect.DeepEqual(controller.table, before) {
		t.Error("the session left the sites it stands on")
	}
}

func TestListsThatMoveNoRouteAreTakenWithoutTheAdapter(t *testing.T) {
	controller := onLists(listing(2, `"203.0.113.0/24"`, "tunnel", rule("zone", "example.ru", "bypass")))
	next := listing(2, `"203.0.113.0/24"`, "tunnel",
		rule("zone", "example.ru", "bypass"), rule("domain", "shop.example.com", "bypass"))

	if wait, err := controller.takeLists([]byte(next), liveChange{rules: true}); wait != "" || err != nil {
		t.Fatalf("waits for %q, %v", wait, err)
	}
	if _, named := controller.table.routing.Rules.MatchRule("shop.example.com"); !named {
		t.Error("the session decides by the rules it had")
	}
}

func TestTheRefusalSetIsReplacedOnlyWhenWhatItRefusesChanges(t *testing.T) {
	none := NameRouting{}
	one := NameRouting{RefusedPrefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}
	other := NameRouting{RefusedPrefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
	byName := routingOf([]byte(withNames("tunnel",
		rule("zone", "ads.example.com", "block"), rule("ip", "198.51.100.7", "block"))))
	byNameAlone := routingOf([]byte(withNames("tunnel", rule("zone", "ads.example.com", "block"))))
	held := NameRouting{HeldRefusals: []flowcond.Refusal{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), When: quicFlows}}}
	heldElsewhere := NameRouting{HeldRefusals: []flowcond.Refusal{{Prefix: netip.MustParsePrefix("203.0.113.0/24"), When: quicFlows}}}
	for _, test := range []struct {
		name          string
		running, next NameRouting
		want          refusalStep
	}{
		{"the first refused address", none, one, refusalsReplaced},
		{"the same addresses", one, one, refusalsStay},
		{"other addresses", one, other, refusalsReplaced},
		{"the last refused address gone", one, none, refusalsReleased},
		{"nothing refused on either side", none, none, refusalsStay},
		{"a refused name keeps the set open", byName, byNameAlone, refusalsReplaced},
		{"the first held address", none, held, refusalsReplaced},
		{"the same held addresses", held, held, refusalsStay},
		{"other held addresses", held, heldElsewhere, refusalsReplaced},
		{"the last held address gone", held, none, refusalsReleased},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := refusalStepBetween(test.running, test.next); got != test.want {
				t.Errorf("step %d, want %d", got, test.want)
			}
		})
	}
}

func TestThePeerIsGivenItsNewSetWhole(t *testing.T) {
	lines := allowedLines(pqpsk.Key{1}, []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"),
	})

	for _, want := range []string{
		"update_only=true\n", "replace_allowed_ips=true\n",
		"allowed_ip=0.0.0.0/1\n", "allowed_ip=128.0.0.0/1\n",
	} {
		if !strings.Contains(lines, want) {
			t.Errorf("the set lacks %q:\n%s", want, lines)
		}
	}
	if !strings.HasPrefix(lines, "public_key=01") {
		t.Errorf("the set names no peer:\n%s", lines)
	}
}

// applied is whether a live change was taken, for tests that ask nothing more.
func applied(answer LiveAnswer, err error) (bool, error) { return answer.Applied, err }
