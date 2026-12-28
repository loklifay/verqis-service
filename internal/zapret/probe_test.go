package zapret

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	bounded "verqis-service/internal/within"

	"verqis.local/dpiprobe"
)

type recordedRun struct {
	stopped bool
	// ended closes when the process ends of itself, nil never does.
	ended chan struct{}
}

func (r *recordedRun) Stop()                 { r.stopped = true }
func (r *recordedRun) Done() <-chan struct{} { return r.ended }
func (r *recordedRun) Err() error            { return errors.New("exited: the driver went away") }

type probeBench struct {
	prober      *Prober
	invocations []Invocation
	runs        []*recordedRun
	answers     map[int]error
	missed      map[netip.Addr]bool
	http3       bool
	attempt     int
	bound       []uint32
}

func newBench(addresses ...string) *probeBench {
	bench := &probeBench{answers: map[int]error{}, missed: map[netip.Addr]bool{}}
	bench.prober = &Prober{
		Start: func(_ context.Context, invocation Invocation) (Stopper, error) {
			bench.invocations = append(bench.invocations, invocation)
			run := &recordedRun{}
			bench.runs = append(bench.runs, run)
			return run, nil
		},
		Physical: func() (uint32, uint32, error) { return 7, 9, nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			var parsed []netip.Addr
			for _, address := range addresses {
				parsed = append(parsed, netip.MustParseAddr(address))
			}
			return parsed, nil
		},
		Handshake: func(_ context.Context, _ string, address netip.Addr, bind uint32) (dpiprobe.Reply, bool, error) {
			bench.bound = append(bench.bound, bind)
			err := bench.answers[bench.attempt]
			bench.attempt++
			if bench.missed[address] {
				return dpiprobe.Reply{}, false, errors.New("i/o timeout")
			}
			return dpiprobe.Reply{HTTP3: bench.http3}, true, err
		},
	}
	return bench
}

var splitMidsld = Strategy{TLS: Stream{Split: []string{"midsld"}}}

func TestTheControlCandidateRunsNoWinws2(t *testing.T) {
	bench := newBench("203.0.113.9")
	bench.answers[0] = errors.New("connection reset")

	outcomes, err := bench.prober.Probe(context.Background(), Search{}, "blocked.example", []Strategy{{}, splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if len(outcomes) != 2 || outcomes[0].Answered || !outcomes[1].Answered {
		t.Fatalf("the outcomes are %+v", outcomes)
	}
	if outcomes[0].Problem != "IPv4: connection reset" {
		t.Errorf("the control's problem reads %q", outcomes[0].Problem)
	}
	if len(bench.invocations) != 1 {
		t.Fatalf("%d runs were started for one strategy", len(bench.invocations))
	}
	if !bench.runs[0].stopped {
		t.Error("the candidate's run outlived its handshake")
	}
}

func TestAHandshakeAfterTheCandidatesWinws2EndedIsNoAnswer(t *testing.T) {
	bench := newBench("203.0.113.9")
	start := bench.prober.Start
	bench.prober.Start = func(ctx context.Context, invocation Invocation) (Stopper, error) {
		run, err := start(ctx, invocation)
		bench.runs[len(bench.runs)-1].ended = make(chan struct{})
		return run, err
	}
	handshake := bench.prober.Handshake
	bench.prober.Handshake = func(ctx context.Context, name string, address netip.Addr, bind uint32) (dpiprobe.Reply, bool, error) {
		close(bench.runs[len(bench.runs)-1].ended)
		return handshake(ctx, name, address, bind)
	}

	outcomes, err := bench.prober.Probe(context.Background(), Search{}, "blocked.example", []Strategy{splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if len(outcomes) != 1 || outcomes[0].Answered || outcomes[0].Unreachable ||
		!strings.Contains(outcomes[0].Problem, "the driver went away") {
		t.Errorf("the outcomes are %+v, want a failure naming why the engine ended", outcomes)
	}
}

func TestACandidateWhoseWinws2EndedBeforeTheCheckIsNotDialled(t *testing.T) {
	bench := newBench("203.0.113.9")
	start := bench.prober.Start
	bench.prober.Start = func(ctx context.Context, invocation Invocation) (Stopper, error) {
		run, err := start(ctx, invocation)
		ended := make(chan struct{})
		close(ended)
		bench.runs[len(bench.runs)-1].ended = ended
		return run, err
	}

	outcomes, err := bench.prober.Probe(context.Background(), Search{}, "blocked.example", []Strategy{splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if len(outcomes) != 1 || outcomes[0].Answered || bench.attempt != 0 {
		t.Errorf("the outcomes are %+v after %d handshakes, want a failure and none", outcomes, bench.attempt)
	}
}

// A name the resolver points at its own network, a block page or an intranet
// host, is told as such, with nothing started or dialled for any candidate.
func TestANameAnsweredOnlyWithReservedAddressesIsSpoofed(t *testing.T) {
	bench := newBench("10.10.34.36")

	outcomes, err := bench.prober.Probe(context.Background(), Search{}, "blocked.example", []Strategy{{}, splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if len(outcomes) != 2 {
		t.Fatalf("the outcomes are %+v", outcomes)
	}
	for _, outcome := range outcomes {
		if outcome.Answered || !outcome.Unreachable || !outcome.Spoofed {
			t.Errorf("outcome %+v, want the name told as answered with reserved addresses", outcome)
		}
	}
	if len(bench.invocations) != 0 || bench.attempt != 0 {
		t.Errorf("%d runs and %d handshakes went to a reserved address", len(bench.invocations), bench.attempt)
	}
}

// One name the resolvers know nothing of leaves the search of the others going, while a machine
// with no way out ends it.
func TestANameWithoutAnAddressIsOutOfReachAlone(t *testing.T) {
	for name, test := range map[string]struct {
		err  error
		want error
	}{
		"no address":   {errNoAddress, nil},
		"silence":      {context.DeadlineExceeded, nil},
		"no interface": {ErrNoInterface, ErrNoInterface},
	} {
		t.Run(name, func(t *testing.T) {
			bench := newBench("203.0.113.9")
			resolve := bench.prober.Resolve
			bench.prober.Resolve = func(ctx context.Context, name string) ([]netip.Addr, error) {
				if name == "gone.example" {
					return nil, test.err
				}
				return resolve(ctx, name)
			}

			gone, err := bench.prober.Probe(context.Background(), Search{Run: 1}, "gone.example", []Strategy{{}, splitMidsld}, time.Second)
			found, foundErr := bench.prober.Probe(context.Background(), Search{Run: 1}, "shut.example", []Strategy{{}}, time.Second)

			if !errors.Is(err, test.want) {
				t.Fatalf("error %v, want %v", err, test.want)
			}
			if test.want == nil && len(gone) != 2 {
				t.Errorf("outcomes %+v, want one a candidate", gone)
			}
			for _, outcome := range gone {
				if outcome.Answered || !outcome.Unreachable || outcome.Spoofed || outcome.Problem == "" {
					t.Errorf("outcome %+v, want the name out of reach", outcome)
				}
			}
			if foundErr != nil || len(found) != 1 || !found[0].Answered {
				t.Errorf("the other name answered %+v, %v", found, foundErr)
			}
		})
	}
}

func TestANameOfAFamilyTheMachineLacksIsOutOfReach(t *testing.T) {
	bench := newBench("2001:db8::9")
	bench.prober.Physical = func() (uint32, uint32, error) { return 7, 0, nil }

	outcomes, err := bench.prober.Probe(context.Background(), Search{}, "v6.example", []Strategy{{}}, time.Second)

	if err != nil || len(outcomes) != 1 || !outcomes[0].Unreachable {
		t.Errorf("answered %+v, %v, want the name out of reach", outcomes, err)
	}
}

func TestALookupCutShortByTheBudgetIsNoVerdict(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bench := newBench()
		bench.prober.Resolve = func(ctx context.Context, _ string) ([]netip.Addr, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()

		outcomes, err := bench.prober.Probe(ctx, Search{Run: 1}, "a.example", []Strategy{{}}, time.Second)

		if err != nil || outcomes == nil || len(outcomes) != 0 {
			t.Errorf("answered %+v, %v, want nothing measured", outcomes, err)
		}
	})
}

// A resolver that turns the addresses round would set each candidate against another node.
func TestARunMeetsOneNodeOfTheName(t *testing.T) {
	bench := newBench()
	asked := 0
	var dialled []string
	bench.prober.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		asked++
		return []netip.Addr{netip.AddrFrom4([4]byte{203, 0, 113, byte(asked)})}, nil
	}
	handshake := bench.prober.Handshake
	bench.prober.Handshake = func(ctx context.Context, name string, address netip.Addr, bind uint32) (dpiprobe.Reply, bool, error) {
		dialled = append(dialled, address.String())
		return handshake(ctx, name, address, bind)
	}
	bench.prober.QUIC = func(_ context.Context, _ string, address netip.Addr, _ uint32, _ dpiprobe.QUICVersion, _ bool) (dpiprobe.QUICReply, error) {
		dialled = append(dialled, address.String())
		return dpiprobe.QUICReply{}, nil
	}
	v4 := uint32(7)
	bench.prober.Physical = func() (uint32, uint32, error) { return v4, 0, nil }
	probe := func(run int64, candidate Strategy) {
		t.Helper()
		if _, err := bench.prober.Probe(context.Background(), Search{Run: run}, "cdn.example", []Strategy{candidate}, time.Second); err != nil {
			t.Fatal(err)
		}
	}

	probe(1, Strategy{})
	probe(1, splitMidsld)
	if _, err := bench.prober.TryQUIC(context.Background(), 1, "CDN.example", time.Second); err != nil {
		t.Fatal(err)
	}
	v4 = 8
	probe(1, Strategy{})
	probe(2, Strategy{})

	want := []string{"203.0.113.1", "203.0.113.1", "203.0.113.1", "203.0.113.2", "203.0.113.3"}
	if !slices.Equal(dialled, want) || asked != 3 {
		t.Errorf("dialled %v over %d lookups, want %v: one node until another network or run", dialled, asked, want)
	}
}

func TestACandidateCapturesOnlyTheNameAndItsAddresses(t *testing.T) {
	bench := newBench("2001:db8::9", "203.0.113.9")

	if _, err := bench.prober.Probe(context.Background(), Search{}, "blocked.example", []Strategy{splitMidsld}, time.Second); err != nil {
		t.Fatal(err)
	}

	invocation := bench.invocations[0]
	if got := string(invocation.Files["hosts-1.txt"]); got != "blocked.example\n" {
		t.Errorf("the hostlist is %q", got)
	}
	options := strings.Join(invocation.Options, "\n")
	for _, address := range []string{"203.0.113.9", "2001:db8::9"} {
		if !strings.Contains(options, address) {
			t.Errorf("the capture leaves out %s:\n%s", address, options)
		}
	}
	if !slices.Equal(bench.bound, []uint32{7, 9}) {
		t.Errorf("the handshakes left by %v, want IPv4 then IPv6", bench.bound)
	}
}

// One address that freezes is a site that does not open for whoever lands on
// it, so the candidate fails and says which family it was.
func TestACandidateThatFailsOnOneFamilyFails(t *testing.T) {
	bench := newBench("203.0.113.9", "2001:db8::9")
	bench.answers[1] = errors.New("i/o timeout")

	outcomes, err := bench.prober.Probe(context.Background(), Search{}, "split.example", []Strategy{splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if outcomes[0].Answered || outcomes[0].Problem != "IPv6: i/o timeout; IPv4 answered" {
		t.Errorf("the outcome is %+v, want a failure on IPv6 beside IPv4 answering", outcomes[0])
	}
}

func TestTheTargetsAreAFewOfEachFamilyTheMachineHas(t *testing.T) {
	addresses := []netip.Addr{
		netip.MustParseAddr("203.0.113.1"),
		netip.MustParseAddr("203.0.113.2"),
		netip.MustParseAddr("203.0.113.3"),
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("2001:db8::2"),
		netip.MustParseAddr("::ffff:203.0.113.1"),
	}
	want := []target{
		{address: netip.MustParseAddr("203.0.113.1"), bind: 7},
		{address: netip.MustParseAddr("203.0.113.2"), bind: 7},
		{address: netip.MustParseAddr("2001:db8::1"), bind: 9},
	}

	if got := pick(addresses, 7, 9); !slices.Equal(got, want) {
		t.Errorf("targets = %v, want each leaving by its family's interface", got)
	}
	if got := pick(addresses, 0, 0); len(got) != 0 {
		t.Errorf("no interface: %v", got)
	}
}

func TestAnIPv6OnlyNameLeavesByTheIPv6Interface(t *testing.T) {
	bench := newBench("2001:db8::9")

	if _, err := bench.prober.Probe(context.Background(), Search{}, "v6.example", []Strategy{{}}, time.Second); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(bench.bound, []uint32{9}) {
		t.Errorf("the handshake left by %v", bench.bound)
	}
}

// A head that offered HTTP/3 is said with the candidate, a failed one included:
// it is what tells a name whose QUIC is silenced from one that never took it.
func TestAnOutcomeSaysWhetherTheNameOffersHTTP3(t *testing.T) {
	bench := newBench("203.0.113.9")
	bench.http3 = true
	bench.answers[0] = errors.New("the connection froze mid-body after the handshake")

	outcomes, err := bench.prober.Probe(context.Background(), Search{}, "blocked.example", []Strategy{{}, splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if len(outcomes) != 2 || !outcomes[0].HTTP3 || !outcomes[1].HTTP3 {
		t.Errorf("the outcomes are %+v", outcomes)
	}
}

func TestAStoppedSearchAnswersWhatItTried(t *testing.T) {
	bench := newBench("203.0.113.9")
	handshake := bench.prober.Handshake
	bench.prober.Handshake = func(ctx context.Context, name string, address netip.Addr, bind uint32) (dpiprobe.Reply, bool, error) {
		if bench.attempt == 1 {
			bench.prober.Stop(0)
		}
		return handshake(ctx, name, address, bind)
	}

	outcomes, err := bench.prober.Probe(context.Background(), Search{}, "blocked.example", []Strategy{{}, splitMidsld, splitMidsld, splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if len(outcomes) != 2 {
		t.Errorf("%d outcomes after a stop at the second", len(outcomes))
	}
}

func TestASearchOverBeforeItsFirstCandidateAnswersAnEmptyList(t *testing.T) {
	bench := newBench("203.0.113.9")
	resolve := bench.prober.Resolve
	bench.prober.Resolve = func(ctx context.Context, name string) ([]netip.Addr, error) {
		bench.prober.Stop(0)
		return resolve(ctx, name)
	}

	outcomes, err := bench.prober.Probe(context.Background(), Search{}, "blocked.example", []Strategy{{}}, time.Second)

	if err != nil || outcomes == nil || len(outcomes) != 0 {
		t.Errorf("answered %v (nil %v), %v", outcomes, outcomes == nil, err)
	}
}

func TestOneSearchAtATime(t *testing.T) {
	bench := newBench("203.0.113.9")
	entered := make(chan struct{})
	release := make(chan struct{})
	bench.prober.Handshake = func(context.Context, string, netip.Addr, uint32) (dpiprobe.Reply, bool, error) {
		close(entered)
		<-release
		return dpiprobe.Reply{}, true, nil
	}

	var group sync.WaitGroup
	group.Add(1)
	go func() {
		defer group.Done()
		_, _ = bench.prober.Probe(context.Background(), Search{}, "a.example", []Strategy{{}}, time.Second)
	}()
	bounded.Receive(t, entered, "the first search reaching the handshake")

	_, err := bench.prober.Probe(context.Background(), Search{}, "b.example", []Strategy{{}}, time.Second)
	close(release)
	group.Wait()

	if !errors.Is(err, ErrProbeBusy) {
		t.Errorf("a second search ran beside the first: %v", err)
	}
}

func TestAnUnusableCandidateIsReportedAndPassedOver(t *testing.T) {
	bench := newBench("203.0.113.9")

	outcomes, err := bench.prober.Probe(context.Background(), Search{}, "a.example",
		[]Strategy{{TLS: Stream{Split: []string{"sniext"}}}, splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if outcomes[0].Answered || outcomes[0].Problem == "" || !outcomes[1].Answered {
		t.Errorf("the outcomes are %+v", outcomes)
	}
}

// A stop lands while a candidate's winws2 is still loading, not after it.
func TestAStopDuringAStartEndsTheSearch(t *testing.T) {
	bench := newBench("203.0.113.9")
	starting := make(chan struct{})
	bench.prober.Start = func(ctx context.Context, _ Invocation) (Stopper, error) {
		close(starting)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	done := make(chan []Outcome)
	go func() {
		outcomes, _ := bench.prober.Probe(context.Background(), Search{}, "example.com",
			[]Strategy{splitMidsld, splitMidsld}, time.Second)
		done <- outcomes
	}()

	<-starting
	bench.prober.Stop(0)

	select {
	case outcomes := <-done:
		if len(outcomes) != 0 {
			t.Errorf("answered %+v, want nothing: the candidate it was starting was never measured", outcomes)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the search went on starting after it was stopped")
	}
}

func quicBench(answers map[string]error) (*probeBench, *[]string) {
	bench := newBench("203.0.113.9", "2001:db8::9")
	var asked []string
	bench.prober.QUIC = func(_ context.Context, _ string, address netip.Addr, bind uint32, version dpiprobe.QUICVersion, prelude bool) (dpiprobe.QUICReply, error) {
		if version.Number() == dpiprobe.QUICv2.Number() {
			return dpiprobe.QUICReply{}, answers["v2"]
		}
		if prelude {
			return dpiprobe.QUICReply{}, answers["prelude"]
		}
		asked = append(asked, address.String())
		bench.bound = append(bench.bound, bind)
		return dpiprobe.QUICReply{Elapsed: 40 * time.Millisecond, Answer: dpiprobe.AnsweredInitial}, answers[address.String()]
	}
	return bench, &asked
}

func TestOneAnsweredAddressPassesTheQUICProbeWithoutWinws2(t *testing.T) {
	bench, asked := quicBench(map[string]error{"203.0.113.9": errors.New("silenced")})

	outcome, err := bench.prober.TryQUIC(context.Background(), 0, "a.example", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !outcome.Answered || outcome.Millis != 40 || outcome.Answer != string(dpiprobe.AnsweredInitial) || outcome.V2 != nil || outcome.Prelude != nil {
		t.Errorf("outcome = %+v, want a handshake answered in 40 ms", outcome)
	}
	if !slices.Equal(*asked, []string{"203.0.113.9", "2001:db8::9"}) || !slices.Equal(bench.bound, []uint32{7, 9}) {
		t.Errorf("asked %v bound to %v", *asked, bench.bound)
	}
	if len(bench.invocations) != 0 {
		t.Errorf("winws2 ran %d times", len(bench.invocations))
	}
}

func TestASilencedQUICProbeNamesTheFirstFamily(t *testing.T) {
	silenced := errors.New("nothing answered the QUIC Initial")
	bench, _ := quicBench(map[string]error{"203.0.113.9": silenced, "2001:db8::9": silenced, "prelude": silenced})

	outcome, err := bench.prober.TryQUIC(context.Background(), 0, "a.example", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Answered || !strings.HasPrefix(outcome.Problem, "IPv4: ") {
		t.Errorf("outcome = %+v, want the IPv4 failure", outcome)
	}
	if outcome.V2 == nil || !*outcome.V2 {
		t.Errorf("v2 = %v, want a version 2 Initial asked and answered", outcome.V2)
	}
	if outcome.Prelude == nil || *outcome.Prelude {
		t.Errorf("prelude = %v, want an Initial after a prelude asked and silenced", outcome.Prelude)
	}
}

func TestAQUICProbeWaitsForNoSearch(t *testing.T) {
	bench, _ := quicBench(nil)
	_, done, err := bench.prober.beginRun(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer done()

	if _, err := bench.prober.TryQUIC(context.Background(), 0, "a.example", time.Second); !errors.Is(err, ErrProbeBusy) {
		t.Errorf("err = %v, want busy", err)
	}
}

func TestAStopOfItsSearchEndsTheQUICProbeAndNoOtherDoes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bench := newBench("203.0.113.9")
		asking := make(chan struct{}, 1)
		bench.prober.QUIC = func(ctx context.Context, _ string, _ netip.Addr, _ uint32, _ dpiprobe.QUICVersion, _ bool) (dpiprobe.QUICReply, error) {
			select {
			case asking <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return dpiprobe.QUICReply{}, ctx.Err()
		}
		done := make(chan error, 1)
		go func() {
			_, err := bench.prober.TryQUIC(context.Background(), 7, "a.example", time.Minute)
			done <- err
		}()
		<-asking

		bench.prober.Stop(8)
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("the stop of another search ended this one")
		default:
		}

		bench.prober.Stop(7)
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want the stop, which is no verdict", err)
		}
	})
}

// Three addresses answering at the last moment after a start that took its
// whole allowance fit in the budget of one candidate, and each candidate adds
// as much again.
func TestTheBudgetHoldsEveryStepAtItsBound(t *testing.T) {
	timeout := 8 * time.Second
	if budget, slowest := Budget(1, timeout), startAllowance+3*timeout; budget < slowest {
		t.Errorf("one candidate gets %s, the slowest it may take is %s", budget, slowest)
	}
	if more, one := Budget(3, timeout)-Budget(2, timeout), Budget(1, timeout)-resolveAllowance; more != one {
		t.Errorf("a candidate more adds %s, one alone takes %s", more, one)
	}
}

// The quick pass asks the first address alone. The confirmation asks every
// one, and an address failing there fails the candidate.
func TestAQuickPassAsksTheFirstAddressAlone(t *testing.T) {
	bench := newBench("203.0.113.1", "203.0.113.2")
	bench.answers[2] = errors.New("the connection froze mid-body after the handshake")

	quick, err := bench.prober.Probe(context.Background(), Search{Run: 1, FirstOnly: true}, "edge.example", []Strategy{splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := bench.prober.Probe(context.Background(), Search{Run: 1}, "edge.example", []Strategy{splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if !quick[0].Answered || bench.attempt != 3 {
		t.Errorf("quick %+v after %d attempts, want one address answered", quick[0], bench.attempt)
	}
	if confirmed[0].Answered || confirmed[0].Unreachable || confirmed[0].Problem != "IPv4: the connection froze mid-body after the handshake" {
		t.Errorf("confirmation %+v, want the second address failing it", confirmed[0])
	}
}

// No connection to any address is the name's, and an address the control
// never reached costs no later candidate of the run a timeout.
func TestAnAddressTheControlMissedIsTheNamesForTheRun(t *testing.T) {
	bench := newBench("203.0.113.9", "2001:db8::9")
	bench.missed[netip.MustParseAddr("2001:db8::9")] = true

	outcomes, err := bench.prober.Probe(context.Background(), Search{Run: 4}, "v6broken.example", []Strategy{{}, splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if !outcomes[0].Answered || !outcomes[1].Answered {
		t.Errorf("outcomes %+v, want both judged on the address reached", outcomes)
	}
	if !slices.Equal(bench.bound, []uint32{7, 9, 7}) {
		t.Errorf("the handshakes left by %v, want the missed address asked once", bench.bound)
	}
}

func TestWhatAStoppedRunLearnedGoesWithIt(t *testing.T) {
	bench := newBench("203.0.113.9")
	if _, err := bench.prober.Probe(context.Background(), Search{Run: 1}, "a.example", []Strategy{{}}, time.Second); err != nil {
		t.Fatal(err)
	}

	bench.prober.Stop(1)

	if bench.prober.memo != nil {
		t.Errorf("the stopped run left %+v", bench.prober.memo)
	}
}

func TestANameNoConnectionReachesIsOutOfReach(t *testing.T) {
	bench := newBench("203.0.113.9")
	bench.missed[netip.MustParseAddr("203.0.113.9")] = true

	outcomes, err := bench.prober.Probe(context.Background(), Search{Run: 5}, "gone.example", []Strategy{{}, splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	for _, outcome := range outcomes {
		if outcome.Answered || !outcome.Unreachable {
			t.Errorf("outcome %+v, want the name out of reach", outcome)
		}
	}
}

// A stop sent late for an ended run must not end the run begun after it.
func TestAStopOfAnotherRunLeavesTheSearchAlone(t *testing.T) {
	bench := newBench("203.0.113.9")
	handshake := bench.prober.Handshake
	bench.prober.Handshake = func(ctx context.Context, name string, address netip.Addr, bind uint32) (dpiprobe.Reply, bool, error) {
		bench.prober.Stop(1)
		return handshake(ctx, name, address, bind)
	}

	outcomes, err := bench.prober.Probe(context.Background(), Search{Run: 2}, "a.example", []Strategy{{}, splitMidsld}, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if len(outcomes) != 2 {
		t.Errorf("%d outcomes, want the search walked to its end", len(outcomes))
	}
}

func TestACallThatComesAfterTheStopOfItsRunIsOverAtOnce(t *testing.T) {
	bench, asked := quicBench(nil)
	bench.prober.Stop(7)

	outcomes, err := bench.prober.Probe(context.Background(), Search{Run: 7}, "a.example", []Strategy{{}, splitMidsld}, time.Second)
	if err != nil || outcomes == nil || len(outcomes) != 0 {
		t.Errorf("answered %v (nil %v), %v", outcomes, outcomes == nil, err)
	}
	if bench.attempt != 0 {
		t.Errorf("%d handshakes for a search already stopped", bench.attempt)
	}
	if _, err := bench.prober.TryQUIC(context.Background(), 7, "a.example", time.Second); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want the stop, which is no verdict", err)
	}
	if len(*asked) != 0 {
		t.Errorf("asked %v over QUIC for a search already stopped", *asked)
	}

	outcomes, err = bench.prober.Probe(context.Background(), Search{Run: 8}, "a.example", []Strategy{{}}, time.Second)
	if err != nil || len(outcomes) != 1 {
		t.Errorf("the next search answered %v, %v", outcomes, err)
	}
}
