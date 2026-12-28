package dnsroute

import (
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"verqis.local/netkit/dnswire"

	"verqis-service/internal/parktest"
	"verqis-service/internal/within"
)

// slowRouter writes its record on every batch, as the Windows ledger does.
type slowRouter struct {
	fakeRouter
	write time.Duration
}

func (r *slowRouter) Add(routes []Route) map[netip.Prefix]error {
	time.Sleep(r.write)
	return r.fakeRouter.Add(routes)
}

// A burst of answers that each lay a route, beside answers whose routes stand: the time from
// Observe to its return. The write stands for the record's flush, measured by
// route.BenchmarkARouteLaidAndTakenBackBesideAHeldRecord at 3-7 ms.
func BenchmarkAnswersQueuedBehindTheRecordWrite(b *testing.B) {
	for _, burst := range []int{16, 64, 256} {
		b.Run("burst="+strconv.Itoa(burst), func(b *testing.B) {
			router := &slowRouter{fakeRouter: *newFakeRouter(), write: 5 * time.Millisecond}
			observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
			known := Answer{Name: "known.ru", Address: netip.MustParseAddr("198.18.255.1"), TTL: dnswire.MaximumLifetime}
			observer.Observe([]Answer{known})

			var laying, standing []time.Duration
			for round := range b.N {
				var mutex sync.Mutex
				var group sync.WaitGroup
				start := make(chan struct{})
				for index := range burst {
					fresh := Answer{
						Name:    "fresh.ru",
						Address: netip.AddrFrom4([4]byte{198, 19, byte(round), byte(index)}),
						TTL:     dnswire.MaximumLifetime,
					}
					for _, answer := range []Answer{fresh, known} {
						group.Go(func() {
							<-start
							began := time.Now()
							observer.Observe([]Answer{answer})
							took := time.Since(began)
							mutex.Lock()
							defer mutex.Unlock()
							if answer == known {
								standing = append(standing, took)
							} else {
								laying = append(laying, took)
							}
						})
					}
				}
				close(start)
				group.Wait()
			}
			report(b, "laying", laying)
			report(b, "standing", standing)
		})
	}
}

func report(b *testing.B, what string, took []time.Duration) {
	slices.Sort(took)
	at := func(share float64) float64 {
		return float64(took[int(share*float64(len(took)-1))].Microseconds()) / 1000
	}
	b.ReportMetric(at(0.50), what+"-p50-ms")
	b.ReportMetric(at(0.95), what+"-p95-ms")
	b.ReportMetric(at(0.99), what+"-p99-ms")
}

// gatedRouter holds each write until the test lets it through.
type gatedRouter struct {
	fakeRouter
	writing chan struct{}
	through chan struct{}
}

func newGatedRouter() *gatedRouter {
	return &gatedRouter{
		fakeRouter: *newFakeRouter(),
		writing:    make(chan struct{}, 8),
		through:    make(chan struct{}, 8),
	}
}

func (r *gatedRouter) Add(routes []Route) map[netip.Prefix]error {
	r.writing <- struct{}{}
	<-r.through
	return r.fakeRouter.Add(routes)
}

func ruAnswer(last byte) Answer {
	return Answer{Name: "site.ru", Address: netip.AddrFrom4([4]byte{198, 18, 0, last}), TTL: dnswire.MaximumLifetime}
}

// observing runs [answers] through [observer] and closes the channel once it
// returned.
func observing(observer *Observer, answers ...Answer) chan struct{} {
	returned := make(chan struct{})
	go func() {
		observer.Observe(answers)
		close(returned)
	}()
	return returned
}

// returned waits for the call [observing] started to return.
func returned(t *testing.T, done <-chan struct{}) {
	t.Helper()
	within.Receive(t, done, "an answer returning")
}

// awaitWrite waits for a write to reach the router.
func (r *gatedRouter) awaitWrite(t *testing.T) {
	t.Helper()
	within.Receive(t, r.writing, "a write reaching the router")
}

// waitGathered returns once [routes] wait behind the write under way.
func waitGathered(t *testing.T, observer *Observer, routes int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		observer.mutex.Lock()
		gathered := observer.open != nil && len(observer.open.wanted) == routes
		observer.mutex.Unlock()
		if gathered {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d routes were not gathered behind the write", routes)
		}
		time.Sleep(time.Millisecond)
	}
}

// waitChanging returns once a change of the rules waits for the write under way.
func waitChanging(t *testing.T, observer *Observer) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		observer.mutex.Lock()
		waiting := observer.changing > 0
		observer.mutex.Unlock()
		if waiting {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the change of the rules never waited for the write")
		}
		time.Sleep(time.Millisecond)
	}
}

// waitArrived returns once the answer just handed to [observing] waits in the
// open batch or for the mutex a write of a change holds.
func waitArrived(t *testing.T, observer *Observer) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		gathered := false
		if observer.mutex.TryLock() {
			gathered = observer.open != nil
			observer.mutex.Unlock()
		}
		if gathered || parktest.Parked("(*Observer).observe(") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the answer did not arrive during the write")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestAnAnswerWhoseRouteStandsIsNotHeldBehindAWrite(t *testing.T) {
	router := newGatedRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	router.through <- struct{}{}
	observer.Observe([]Answer{ruAnswer(1)})
	router.awaitWrite(t)

	laying := observing(observer, ruAnswer(2))
	router.awaitWrite(t)

	select {
	case <-observing(observer, ruAnswer(1)):
	case <-time.After(5 * time.Second):
		t.Fatal("an answer whose route stands waited behind another's write")
	}
	router.through <- struct{}{}
	returned(t, laying)
}

func TestAnAnswerForAnAddressBeingRoutedWaitsUntilTheRouteIsIn(t *testing.T) {
	router := newGatedRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	first := observing(observer, ruAnswer(1))
	router.awaitWrite(t)

	again := observing(observer, ruAnswer(1))
	select {
	case <-again:
		t.Fatal("the answer went out before the route its address waits for")
	case <-time.After(100 * time.Millisecond):
	}
	router.through <- struct{}{}
	returned(t, first)
	returned(t, again)
	if router.added[netip.MustParsePrefix("198.18.0.1/32")] != DirectionBypass {
		t.Errorf("routes %v", router.added)
	}
}

func TestAnswersArrivingDuringAWriteGoInByTheNextOne(t *testing.T) {
	router := newGatedRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	first := observing(observer, ruAnswer(1))
	router.awaitWrite(t)

	var later []chan struct{}
	for last := range byte(3) {
		later = append(later, observing(observer, ruAnswer(10+last)))
	}
	waitGathered(t, observer, 3)
	router.through <- struct{}{}
	router.awaitWrite(t)
	router.through <- struct{}{}

	returned(t, first)
	for _, done := range later {
		returned(t, done)
	}
	if router.adds != 2 || len(router.added) != 4 {
		t.Errorf("%d writes laid %v, want two for four routes", router.adds, router.added)
	}
}

func TestAnAnswerThatReportsJoinsTheBatchOfOneThatDoesNot(t *testing.T) {
	router := newGatedRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	first := observing(observer, ruAnswer(1))
	router.awaitWrite(t)
	observer.mutex.Lock()
	asked, _ := observer.decideLocked([]Answer{ruAnswer(2)}, observer.now(), nil)
	silent := observer.enqueueLocked(asked, false)
	if silent.laid != nil {
		t.Error("a batch no answer reports keeps what went in")
	}
	observer.mutex.Unlock()

	reported := make(chan []Decision, 1)
	go func() { reported <- observer.Observe([]Answer{ruAnswer(3)}) }()
	waitGathered(t, observer, 2)
	router.through <- struct{}{}
	router.awaitWrite(t)
	router.through <- struct{}{}

	returned(t, first)
	returned(t, silent.done)
	if applied := within.Receive(t, reported, "the answer that reports"); len(applied) != 1 || applied[0].Destination != netip.MustParsePrefix("198.18.0.3/32") {
		t.Errorf("reported %v, want its own route alone", applied)
	}
}

func TestClearTakesBackTheRoutesStillWaitingToGoIn(t *testing.T) {
	router := newGatedRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	first := observing(observer, ruAnswer(1))
	router.awaitWrite(t)
	second := observing(observer, ruAnswer(2))
	waitGathered(t, observer, 1)

	cleared := make(chan struct{})
	go func() {
		observer.Clear()
		close(cleared)
	}()
	router.through <- struct{}{}
	router.awaitWrite(t)
	router.through <- struct{}{}
	returned(t, cleared)
	returned(t, first)
	returned(t, second)

	if len(router.added) != 0 || observer.Held().Routes != 0 {
		t.Errorf("left after the clear: %v, %d held", router.added, observer.Held().Routes)
	}
}

// An answer whose route waits behind another batch's write is given up with
// its question's budget, rather than holding the handler, and the close or
// the move of the network behind it, until that write ends.
func TestAnAnswerWaitingBehindAWriteIsGivenUpWithItsBudget(t *testing.T) {
	upstream := startUpstream(t, "198.18.0.9")
	router := newGatedRouter()
	server := serverOn(upstream)
	server.observer = NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	server.budget = 300 * time.Millisecond
	first := observing(server.observer, ruAnswer(1))
	router.awaitWrite(t)

	answered := make(chan *dns.Msg, 1)
	go func() { answered <- ask(server, "www.example.ru") }()
	outlived := false
	select {
	case answer := <-answered:
		if answer == nil || answer.Rcode != dns.RcodeServerFailure {
			t.Errorf("answered %v, want a server failure without the address", answer)
		}
	case <-time.After(5 * time.Second):
		outlived = true
		t.Error("the handler outlived its budget behind another batch's write")
	}
	router.through <- struct{}{}
	returned(t, first)
	router.through <- struct{}{}
	if outlived {
		within.Receive(t, answered, "the handler's answer once the write ended")
	}
}

// A change of the rules is not put off by answers that keep arriving while
// each write runs: it takes its turn after the batch gathered before it.
func TestAChangeOfTheRulesIsNotPutOffByAnswersArrivingDuringEachWrite(t *testing.T) {
	router := newGatedRouter()
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	observed := []chan struct{}{observing(observer, ruAnswer(1))}
	router.awaitWrite(t)

	changed := make(chan struct{})
	go func() {
		observer.SetRules(zoneRules(DirectionTunnel, DirectionBypass))
		close(changed)
	}()
	waitChanging(t, observer)

	writes := 1
	for waiting := true; waiting; {
		observed = append(observed, observing(observer, ruAnswer(byte(10+writes))))
		waitArrived(t, observer)
		router.through <- struct{}{}
		select {
		case <-changed:
			waiting = false
		case <-router.writing:
			writes++
			select {
			case <-changed:
				router.through <- struct{}{}
				waiting = false
			default:
			}
			if waiting && writes > 6 {
				t.Fatalf("the change of the rules still waits after %d writes", writes)
			}
		}
	}

	go func() {
		for range router.writing {
			router.through <- struct{}{}
		}
	}()
	for _, done := range observed {
		returned(t, done)
	}
	for destination, direction := range router.added {
		if direction != DirectionTunnel {
			t.Errorf("%v is laid %v after the change, want into the tunnel", destination, direction)
		}
	}
}

// An answer whose routes all stand already, as the resolver sees most of them:
// what settling it costs the question.
func BenchmarkAnAnswerWhoseRoutesStand(b *testing.B) {
	for _, count := range []int{1, 8, 32} {
		b.Run("addresses="+strconv.Itoa(count), func(b *testing.B) {
			observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), newFakeRouter(), nil, nil)
			answers := make([]Answer, 0, count)
			for index := range count {
				answers = append(answers, Answer{
					Name:    "known.ru",
					Address: netip.AddrFrom4([4]byte{198, 18, 0, byte(index)}),
					TTL:     dnswire.MaximumLifetime,
				})
			}
			observer.Observe(answers)
			for b.Loop() {
				if err := observer.routeAnswers(b.Context(), answers); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
