package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/route"
	"verqis-service/internal/tunnel/xray"
)

// coreless is a session whose reload closed the core and could not start
// another: the adapter still counts, the core does not.
type coreless struct{}

func (coreless) Statistics() (route.Counters, error) { return route.Counters{}, nil }

func (coreless) RemoteTraffic() (route.Counters, error) {
	return route.Counters{}, xray.ErrAdapterFailed
}

func (coreless) TunnelTraffic() (route.Counters, error) {
	return route.Counters{}, xray.ErrAdapterFailed
}

func (coreless) SelectorTraffic() (route.Counters, error) {
	return route.Counters{}, xray.ErrAdapterFailed
}

func (coreless) Answers(context.Context) bool { return false }

func TestASessionLeftWithoutACoreEnds(t *testing.T) {
	controller := newXrayController()
	var states []State
	var failure error
	controller.OnState = func(snapshot Snapshot) { states = append(states, snapshot.State) }
	controller.OnError = func(err error) { failure = err }

	begun, _ := controller.begin(nil)
	controller.raised(begun.generation, func() {})
	controller.report(begun.generation, coreless{}, begun.stop)

	if got := states[len(states)-1]; got != StateDisconnected {
		t.Errorf("states = %v, want disconnected last", states)
	}
	if !errors.Is(failure, ErrStartFailed) {
		t.Errorf("error = %v, want the start failure", failure)
	}
	if controller.current(begun.generation) {
		t.Error("the session without a core is still current")
	}
}

// flakyCounters fails the readings [failing] says to, and counts the rest.
type flakyCounters struct {
	reads   int
	failing func(read int) error
}

func (f *flakyCounters) Statistics() (route.Counters, error) {
	f.reads++
	if err := f.failing(f.reads); err != nil {
		return route.Counters{}, err
	}
	return route.Counters{SentBytes: uint64(f.reads)}, nil
}

func (f *flakyCounters) RemoteTraffic() (route.Counters, error) { return route.Counters{}, nil }

func (f *flakyCounters) TunnelTraffic() (route.Counters, error) { return route.Counters{}, nil }

func (f *flakyCounters) SelectorTraffic() (route.Counters, error) { return route.Counters{}, nil }

func (f *flakyCounters) Answers(context.Context) bool { return true }

// reportOver runs the report loop over [session] until it ends or [samples]
// statistics went out, and answers what failed it.
func reportOver(t *testing.T, session xrayCounters, samples int) (published int, failure error, current bool) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		controller := newXrayController()
		controller.OnError = func(err error) { failure = err }
		begun, _ := controller.begin(nil)
		controller.raised(begun.generation, func() {})
		defer close(begun.running)
		controller.OnStatistics = func(Statistics) {
			published++
			if published == samples {
				close(begun.stop)
			}
		}
		controller.report(begun.generation, session, begun.stop)
		current = controller.current(begun.generation)
	})
	return published, failure, current
}

func TestAnXrayReadingThatFailsOnceSkipsOnlyItsSample(t *testing.T) {
	session := &flakyCounters{failing: func(read int) error {
		if read == 1 {
			return errors.New("the system cannot complete the request")
		}
		return nil
	}}

	published, failure, current := reportOver(t, session, 2)
	if failure != nil || !current {
		t.Fatalf("one failed reading ended the session: %v", failure)
	}
	if published != 2 {
		t.Errorf("%d samples went out, want the two after the miss", published)
	}
}

func TestAnXrayAdapterTheMachineLostEndsTheSessionAtOnce(t *testing.T) {
	session := &flakyCounters{failing: func(int) error {
		return fmt.Errorf("%w: not found", route.ErrInterfaceGone)
	}}

	_, failure, current := reportOver(t, session, 1)
	if !errors.Is(failure, ErrStartFailed) || current {
		t.Errorf("error = %v, current = %v; want the session ended", failure, current)
	}
	if session.reads != 1 {
		t.Errorf("the lost adapter was read %d times", session.reads)
	}
}

func TestAnXrayReadingThatKeepsFailingEndsTheSession(t *testing.T) {
	session := &flakyCounters{failing: func(int) error { return errors.New("the system cannot complete the request") }}

	_, failure, current := reportOver(t, session, 1)
	if !errors.Is(failure, ErrStartFailed) || current {
		t.Errorf("error = %v, current = %v; want the session ended", failure, current)
	}
	if session.reads != xrayMissedReadings {
		t.Errorf("ended after %d readings, want %d", session.reads, xrayMissedReadings)
	}
}

// besideSelector is a session asked all the time whose selector's server answers, and whose
// tunnel does only where [carried] says so.
type besideSelector struct {
	carried bool
	reads   uint64
}

func (b *besideSelector) Statistics() (route.Counters, error) {
	b.reads++
	return route.Counters{SentBytes: b.reads * 1000}, nil
}

func (b *besideSelector) RemoteTraffic() (route.Counters, error) {
	return route.Counters{ReceivedBytes: b.reads * 500}, nil
}

func (b *besideSelector) TunnelTraffic() (route.Counters, error) {
	if b.carried {
		return b.RemoteTraffic()
	}
	return route.Counters{}, nil
}

func (b *besideSelector) SelectorTraffic() (route.Counters, error) {
	if b.carried {
		return route.Counters{}, nil
	}
	return route.Counters{SentBytes: b.reads * 100, ReceivedBytes: b.reads * 500}, nil
}

func (b *besideSelector) Answers(context.Context) bool { return b.carried }

func TestASelectorThatAnswersDoesNotHideADeadTunnel(t *testing.T) {
	for _, testCase := range []struct {
		about   string
		carried bool
		want    State
	}{
		{"a server of its own", false, StateReconnecting},
		{"one the tunnel goes by", true, StateConnected},
	} {
		t.Run(testCase.about, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				controller := newXrayController()
				var state State
				controller.OnState = func(snapshot Snapshot) { state = snapshot.State }
				begun, _ := controller.begin(nil)
				controller.raised(begun.generation, func() {})
				time.AfterFunc(answerGrace+10*time.Second, func() { close(begun.stop) })
				defer close(begun.running)
				controller.report(begun.generation, &besideSelector{carried: testCase.carried}, begun.stop)

				if state != testCase.want {
					t.Errorf("state = %v, want %v", state, testCase.want)
				}
			})
		})
	}
}

func TestASampleNamesWhatSelectorsCarriedOfIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		controller := newXrayController()
		var last Statistics
		controller.OnStatistics = func(statistics Statistics) { last = statistics }
		begun, _ := controller.begin(nil)
		controller.raised(begun.generation, func() {})
		time.AfterFunc(pollInterval+pollInterval/2, func() { close(begun.stop) })
		defer close(begun.running)
		controller.report(begun.generation, &besideSelector{}, begun.stop)

		if last.ReceivedBytes != 500 || last.SelectorReceivedBytes != 500 || last.SentBytes != 1000 || last.SelectorSentBytes != 100 {
			t.Errorf("sample = %+v, want all of the answer the selector's", last)
		}
	})
}

// busySelector carries on between any two readings of a session.
type busySelector struct {
	besideSelector
	carried uint64
}

func (b *busySelector) RemoteTraffic() (route.Counters, error) {
	b.carried += 100
	return route.Counters{ReceivedBytes: b.carried}, nil
}

func (b *busySelector) SelectorTraffic() (route.Counters, error) { return b.RemoteTraffic() }

func TestWhatASelectorCarriesBetweenTheReadingsIsNotTheSessionsOwn(t *testing.T) {
	read, err := readXrayCounters(&busySelector{})
	if err != nil {
		t.Fatal(err)
	}
	if read.selectors.ReceivedBytes < read.remote.ReceivedBytes {
		t.Errorf("%d of %d bytes are the selector's, the rest reads as an answer of the server",
			read.selectors.ReceivedBytes, read.remote.ReceivedBytes)
	}
}

// xrayAt is an XRay session whose server is named rather than addressed.
func xrayAt(t *testing.T) []byte {
	t.Helper()
	document, err := json.Marshal(`{
	  "inbounds": [{"listen": "10.33.0.2", "port": 10808, "protocol": "socks"}],
	  "outbounds": [{"protocol": "vless", "settings": {"address": "vpn.example.org", "port": 443}}]
	}`)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(`{"protocol": "xray", "hostName": "vpn.example.org", "xray_config_data": {"config": ` + string(document) + `}}`)
}

// resolvingAfter fails the lookups before [answers] and then answers.
func resolvingAfter(answers int, asked *int) xray.Params {
	return xray.Params{Resolve: func(context.Context, string) ([]netip.Addr, error) {
		*asked++
		if *asked < answers {
			return nil, errors.New("no resolver answered")
		}
		return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
	}}
}

// A network that just came up may not answer names yet.
func TestAnXrayServerNameThatDidNotResolveIsAskedAgain(t *testing.T) {
	asked := 0
	config, err := parseXray(context.Background(), xrayAt(t), resolvingAfter(2, &asked), time.Millisecond)
	if err != nil {
		t.Fatalf("the second lookup answered, yet: %v", err)
	}
	if asked != 2 || config.Endpoint != netip.MustParseAddr("198.51.100.7") {
		t.Errorf("asked %d times for %v", asked, config.Endpoint)
	}
}

// The start the client asked for dials the address its probe chose. The session
// it keeps names the server, so every raise after it looks the name up again.
func TestAnXrayStartDialsTheAddressThatAnsweredAndARaiseAfterItTheName(t *testing.T) {
	asked := 0
	sent := bytes.Replace(xrayAt(t), []byte(`"hostName"`), []byte(`"answeringAddress": "198.51.100.8", "hostName"`), 1)

	config, err := parseXray(context.Background(), sent, resolvingAfter(1, &asked), time.Millisecond)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if asked != 0 || config.Endpoint != netip.MustParseAddr("198.51.100.8") {
		t.Errorf("asked %d times for %v, want the address that answered", asked, config.Endpoint)
	}

	config, err = parseXray(context.Background(), withoutAnsweringAddress(sent), resolvingAfter(1, &asked), time.Millisecond)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if asked != 1 || config.Endpoint != netip.MustParseAddr("198.51.100.7") {
		t.Errorf("asked %d times for %v, want the name looked up", asked, config.Endpoint)
	}
}

func TestAnXrayStartCalledOffBetweenLookupsStopsAsking(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	asked := 0
	params := xray.Params{Resolve: func(context.Context, string) ([]netip.Addr, error) {
		asked++
		cancel()
		return nil, errors.New("no resolver answered")
	}}

	_, err := parseXray(ctx, xrayAt(t), params, time.Hour)
	if !errors.Is(err, xray.ErrUnresolved) || asked != 1 {
		t.Errorf("got %v after %d lookups, want the stop to end the asking", err, asked)
	}
}

func TestAnXrayConfigThatCannotRunIsNotReadAgain(t *testing.T) {
	asked := 0
	_, err := parseXray(context.Background(), []byte(`{"protocol": "xray", "hostName": "vpn.example.org"}`),
		resolvingAfter(1, &asked), time.Millisecond)
	if !errors.Is(err, xray.ErrInvalidConfig) || asked != 0 {
		t.Errorf("got %v after %d lookups, want the config refused at once", err, asked)
	}
}

// No adapter stands near the gateway, so nothing is laid.
func TestAnXraySessionReportsTheNetworksWhoseGatewayNoAdapterStandsNear(t *testing.T) {
	controller := newXrayController()
	var heard []Snapshot
	controller.OnState = func(snapshot Snapshot) { heard = append(heard, snapshot) }
	behind := []route.LocalRoute{{Network: netip.MustParsePrefix("10.99.0.0/16"), Gateway: netip.MustParseAddr("203.0.113.1")}}

	away := route.Physical{LocalRoutes: behind}
	controller.layLocalRoutes(0, away)
	controller.layLocalRoutes(0, away)

	if len(heard) != 1 || !slices.Equal(heard[0].UnreachableGateways, behind) {
		t.Errorf("heard %+v, want the network reported once", heard)
	}
	if left := controller.routesLeft(); left != 0 {
		t.Errorf("%d routes were laid for a network with no way", left)
	}
	controller.down()
	if got := controller.Snapshot().UnreachableGateways; got != nil {
		t.Errorf("a stopped session still reports %v", got)
	}
}

// One of two routes past the adapter refuses with the gateway near. No network
// event follows.
func TestAnXraySetThatWentInPartlyIsLaidAgainOnAFreshReadOfTheNetwork(t *testing.T) {
	controller := newXrayController()
	debt, waiting := heldLayDebt()
	controller.owedLocal.Schedule = debt.Schedule
	begun, _ := controller.begin(nil)
	near := route.Physical{
		Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7, Index: 7}},
		LocalRoutes: []route.LocalRoute{
			{Network: netip.MustParsePrefix("10.99.0.0/16"), Gateway: netip.MustParseAddr("192.168.1.2")},
			{Network: netip.MustParsePrefix("10.98.0.0/16"), Gateway: netip.MustParseAddr("192.168.1.2")},
		},
	}
	controller.readNetwork = func() (route.Physical, bool) { return near, true }
	var tries [][]netip.Prefix
	controller.layRoutesPast = func(_ route.Physical, prefixes []netip.Prefix, _ func() bool) (int, []netip.Prefix, error) {
		tries = append(tries, prefixes)
		if len(tries) == 1 {
			return 1, nil, errors.New("the system refused one route")
		}
		return len(prefixes), nil, nil
	}

	controller.layLocalRoutes(begun.generation, near)
	runRetries(waiting)

	if len(tries) != 2 || len(tries[1]) != 2 {
		t.Errorf("laid %v, want the whole set laid again", tries)
	}
	if controller.owedLocal.owed() {
		t.Error("still owed once the set stands")
	}
}

func TestAStoppedXraySessionIsOwedNoRoutesPastTheAdapter(t *testing.T) {
	controller := newXrayController()
	debt, waiting := heldLayDebt()
	controller.owedLocal.Schedule = debt.Schedule
	begun, _ := controller.begin(nil)
	near := route.Physical{
		Connected:   []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7, Index: 7}},
		LocalRoutes: []route.LocalRoute{{Network: netip.MustParsePrefix("10.99.0.0/16"), Gateway: netip.MustParseAddr("192.168.1.2")}},
	}
	controller.readNetwork = func() (route.Physical, bool) { return near, true }
	tries := 0
	controller.layRoutesPast = func(route.Physical, []netip.Prefix, func() bool) (int, []netip.Prefix, error) {
		tries++
		return 0, nil, errors.New("the system refused the route")
	}

	controller.layLocalRoutes(begun.generation, near)
	controller.stopping(func() {})
	runRetries(waiting)

	if tries != 1 || controller.owedLocal.owed() {
		t.Errorf("tries = %d, owed = %v after the stop", tries, controller.owedLocal.owed())
	}
}

// A move whose network would not read lays nothing, reports no gateway gone
// and is followed again on a fresh read.
func TestAnXrayNetworkThatWouldNotReadMovesNothingAndIsReadAgain(t *testing.T) {
	controller := newXrayController()
	debt, waiting := heldLayDebt()
	controller.owedMove.Schedule = debt.Schedule
	controller.begin(nil)
	near := route.Physical{
		Connected:   []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7, Index: 7}},
		LocalRoutes: []route.LocalRoute{{Network: netip.MustParsePrefix("10.99.0.0/16"), Gateway: netip.MustParseAddr("192.168.1.2")}},
	}
	reads := []bool{false}
	controller.readNetwork = func() (route.Physical, bool) {
		if len(reads) > 0 {
			reads = reads[1:]
			return route.Physical{}, false
		}
		return near, true
	}
	var laid [][]netip.Prefix
	controller.layRoutesPast = func(_ route.Physical, prefixes []netip.Prefix, _ func() bool) (int, []netip.Prefix, error) {
		laid = append(laid, prefixes)
		return len(prefixes), nil, nil
	}

	controller.rebindToNetwork()
	if len(laid) != 0 || !controller.owedMove.owed() {
		t.Fatalf("laid %v, owed %v after a read that failed; want nothing laid and the read owed", laid, controller.owedMove.owed())
	}
	runRetries(waiting)

	if len(laid) != 1 || len(laid[0]) != 1 {
		t.Errorf("laid %v, want the network behind the gateway once it read", laid)
	}
	if controller.owedMove.owed() {
		t.Error("a read that succeeded is still owed")
	}
}

// The network reads, and only the way out of the core's dials did not.
func TestAnXrayWayOutThatWasNotMovedIsMovedWithoutAnotherNotification(t *testing.T) {
	controller := newXrayController()
	debt, waiting := heldLayDebt()
	controller.owedMove.Schedule = debt.Schedule
	controller.begin(nil)
	controller.readNetwork = func() (route.Physical, bool) { return route.Physical{}, true }
	uplink, network := uint32(4), uint32(9)
	refused := false
	controller.rebindUplink = func() error {
		if !refused {
			refused = true
			return errors.New("the routes would not read")
		}
		uplink = network
		return nil
	}

	controller.rebindToNetwork()
	if uplink == network || !controller.owedMove.owed() {
		t.Fatalf("dialling through %d, owed %v after a refusal; want the move owed", uplink, controller.owedMove.owed())
	}
	runRetries(waiting)

	if uplink != network {
		t.Errorf("the next connection leaves through %d, want %d", uplink, network)
	}
	if controller.owedMove.owed() {
		t.Error("a move that went through is still owed")
	}
}

func TestAStoppedXraySessionIsOwedNoMove(t *testing.T) {
	controller := newXrayController()
	debt, waiting := heldLayDebt()
	controller.owedMove.Schedule = debt.Schedule
	controller.begin(nil)
	controller.readNetwork = func() (route.Physical, bool) { return route.Physical{}, true }
	tries := 0
	controller.rebindUplink = func() error { tries++; return errors.New("the routes would not read") }

	controller.rebindToNetwork()
	controller.stopping(func() {})
	runRetries(waiting)

	if tries != 1 || controller.owedMove.owed() {
		t.Errorf("tries = %d, owed = %v after the stop", tries, controller.owedMove.owed())
	}
}

// swapping answers each swap with [swap] and counts the reloads after it.
type swapping struct {
	swap    func() (bool, error)
	reloads int
}

func (s *swapping) Swap(*xray.Config) (bool, error) { return s.swap() }

func (s *swapping) Reload(*xray.Config) error {
	s.reloads++
	return nil
}

func TestAChangeOfOutboundsIsSwappedAndAnyOtherRestartsTheCore(t *testing.T) {
	for name, test := range map[string]struct {
		swap    func() (bool, error)
		dropped bool
		reloads int
	}{
		"swapped":                {func() (bool, error) { return false, nil }, false, 0},
		"swapped a multiplex":    {func() (bool, error) { return true, nil }, true, 0},
		"beyond the outbounds":   {func() (bool, error) { return false, xray.ErrBeyondOutbounds }, true, 1},
		"an outbound that fails": {func() (bool, error) { return false, errors.New("the outbound did not build") }, true, 1},
	} {
		t.Run(name, func(t *testing.T) {
			session := &swapping{swap: test.swap}

			dropped, err := takeDocument(session, &xray.Config{})

			if err != nil || dropped != test.dropped || session.reloads != test.reloads {
				t.Errorf("dropped %v after %d reloads, %v; want %v after %d", dropped, session.reloads, err, test.dropped, test.reloads)
			}
		})
	}
}

func TestTheDpiBypassHearsOfANewServerBeforeTheCoreDialsIt(t *testing.T) {
	controller := newXrayController()
	begun, _ := controller.begin(func() { controller.endpoints = []netip.Addr{netip.MustParseAddr("203.0.113.1")} })
	var excluded [][]netip.Addr
	controller.OnServersAhead = func() { excluded = append(excluded, controller.serverEndpoints()) }
	next := []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("198.51.100.7")}

	running := controller.excludeAhead(begun.generation, next)
	controller.excludeAhead(begun.generation, running)

	want := []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("198.51.100.7")}
	if len(excluded) != 1 || !slices.Equal(excluded[0], want) {
		t.Errorf("heard %v, want %v once", excluded, want)
	}
	if !slices.Equal(running, want[:1]) {
		t.Errorf("answered %v, want the servers before the change", running)
	}
}

func TestSubnetsThatWouldNotReadLeaveTheCoreWithThoseItHolds(t *testing.T) {
	var handed [][]netip.Prefix
	hand := func(subnets []netip.Prefix) { handed = append(handed, subnets) }

	if _, read := handSubnets(route.Physical{}, errors.New("the table would not read"), nil, hand); read || len(handed) != 0 {
		t.Errorf("read %v, handed %v; want the core left alone", read, handed)
	}
	home := route.Physical{Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7}}}
	if _, read := handSubnets(home, nil, nil, hand); !read || len(handed) != 1 || !slices.Equal(handed[0], []netip.Prefix{home.Connected[0].Prefix}) {
		t.Errorf("read %v, handed %v; want the network's subnet", read, handed)
	}
}

func TestAnXraySessionStaysOnTheNetworkReadLast(t *testing.T) {
	controller := newXrayController()
	controller.begin(nil)
	controller.permits.candidates = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	reading, release := make(chan struct{}), make(chan struct{})
	read := readsInTurn(reading, release, standingOn("192.168.1.0/24"), standingOn("192.168.7.0/24"))
	controller.readNetwork = func() (route.Physical, bool) { return read(), true }

	passOvertaking(t, "(*xrayController).followMove(", controller.rebindToNetwork, reading, release)

	if want := []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24")}; !slices.Equal(controller.granted, want) {
		t.Errorf("the kill switch lets out %v, want %v", controller.granted, want)
	}
}
