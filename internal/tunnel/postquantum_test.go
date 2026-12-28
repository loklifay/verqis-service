package tunnel

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/within"

	"verqis.local/pqpsk"
)

func TestPostQuantumFromReadsThePeerAndTheSource(t *testing.T) {
	document := awgClientJSON(
		`"config_version": 0,`,
		`"config_version": 0,
	  "pqPsk": {"address": "10.8.1.1", "port": 51830},`,
		`"client_ip": "10.8.1.2",`,
		`"client_ip": "fd00::2, 10.8.1.2",`,
	)

	plan := PostQuantumFrom([]byte(document))
	if plan.Peer != netip.MustParseAddrPort("10.8.1.1:51830") {
		t.Fatalf("peer = %v", plan.Peer)
	}
	source, found := sourceFor(plan)
	if !found || source != netip.MustParseAddr("10.8.1.2") {
		t.Fatalf("source = %v, %v; want the address of the family of the peer", source, found)
	}
}

func TestASessionWithoutTheBlockDoesNotAsk(t *testing.T) {
	for _, document := range []string{
		awgClientJSON(),
		awgClientJSON(`"config_version": 0,`, `"config_version": 0, "pqPsk": {"address": "10.8.1.1"},`),
		awgClientJSON(`"config_version": 0,`, `"config_version": 0, "pqPsk": {"address": "gateway", "port": 51830},`),
	} {
		if plan := PostQuantumFrom([]byte(document)); plan.Wanted() {
			t.Errorf("plan = %+v from %s", plan, document)
		}
	}
}

func TestTheInstallationComesFromTheConfig(t *testing.T) {
	config, err := FromClientJSON([]byte(awgClientJSON()))
	if err != nil {
		t.Fatal(err)
	}
	installation, found := installationOf(config)
	if !found {
		t.Fatal("no installation in a config with a peer")
	}
	psk, err := pqpsk.ParseKey(presharedKey)
	if err != nil {
		t.Fatal(err)
	}
	if installation.PSK != psk || installation.Private.IsZero() || installation.Server.IsZero() {
		t.Fatalf("installation = %+v", installation)
	}
}

func TestAChangeForAnotherSessionIsNotApplied(t *testing.T) {
	controller := &Controller{uapiRequests: make(chan *uapiRequest, 1)}
	request := &uapiRequest{generation: 1, lines: "private_key=00\n", done: make(chan error, 1)}
	controller.uapiRequests <- request

	controller.serveUAPIRequest(2, &uapiConnection{})
	if err := <-request.done; !errors.Is(err, errUAPIUnanswered) {
		t.Fatalf("done = %v", err)
	}
}

func TestAChangeOfAnExchangeCalledOffIsNotApplied(t *testing.T) {
	controller := &Controller{uapiRequests: make(chan *uapiRequest, 1)}
	engine := controller.liveEngine(1)
	controller.stopPostQuantum()
	request := &uapiRequest{generation: 1, turn: engine.turn, lines: "private_key=00\n", done: make(chan error, 1)}
	controller.uapiRequests <- request

	controller.serveUAPIRequest(1, &uapiConnection{})
	if err := <-request.done; !errors.Is(err, errUAPIUnanswered) {
		t.Fatalf("done = %v", err)
	}
}

func TestAnExchangeUnderAnotherServerWaitsForItsOwnHandshake(t *testing.T) {
	shaken := time.Now()
	controller := &Controller{generation: 1, handshakes: HandshakeHistory{Last: shaken}}
	if err := controller.waitForHandshake(context.Background(), 1, time.Time{}); err != nil {
		t.Fatalf("the session's handshake was not taken: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := controller.waitForHandshake(ctx, 1, shaken); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the old server's handshake was built on: %v", err)
	}
}

func TestAChangeNobodyTakesTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		controller := &Controller{uapiRequests: make(chan *uapiRequest)}
		started := time.Now()
		err := controller.liveEngine(1).Set("private_key=00\n")
		if !errors.Is(err, errUAPIUnanswered) {
			t.Fatalf("Set = %v", err)
		}
		if time.Since(started) < uapiRequestWait {
			t.Fatal("Set gave up before the owner of the connection had a chance to look")
		}
	})
}

// The exchange of a session gone runs on to its first word after the next
// session began without one.
func TestAnExchangeCalledOffSaysNothingOverTheNextSession(t *testing.T) {
	controller := &Controller{generation: 2}
	controller.postQuantum.Store(int32(pqpsk.StateOff))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	controller.startPostQuantum(ctx, 1, postQuantumExchange{}, func(netip.Addr) error { return nil })

	if got := pqpsk.State(controller.postQuantum.Load()); got != pqpsk.StateOff {
		t.Errorf("the next session reads %v, want off", got)
	}
}

// answeringUAPI is a tunnel's UAPI that takes every change [delay] after it
// arrives, and hands over each one it took.
func answeringUAPI(t *testing.T, delay time.Duration) (*uapiConnection, <-chan string) {
	t.Helper()
	ours, theirs := net.Pipe()
	t.Cleanup(func() {
		ours.Close()
		theirs.Close()
	})
	taken := make(chan string, 8)
	go func() {
		reader := bufio.NewReader(theirs)
		for {
			var request strings.Builder
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if line == "\n" {
					break
				}
				request.WriteString(line)
			}
			time.Sleep(delay)
			taken <- request.String()
			if _, err := io.WriteString(theirs, "errno=0\n\n"); err != nil {
				return
			}
		}
	}()
	return &uapiConnection{connection: ours, reader: bufio.NewReader(ours)}, taken
}

// quickEngine waits for the owner of the connection far less than a session.
func quickEngine(controller *Controller) liveEngine {
	engine := controller.liveEngine(1)
	engine.wait = 20 * time.Millisecond
	return engine
}

// The owner of the connection looks only between readings that answered, so a
// change can sit in the queue past the wait of whoever asked for it.
func TestAChangeGivenUpOnBeforeItWasTakenNeverLands(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		controller := &Controller{uapiRequests: make(chan *uapiRequest, 1)}
		if err := quickEngine(controller).Set("private_key=01\n"); !errors.Is(err, errUAPIUnanswered) {
			t.Fatalf("Set = %v, want unanswered", err)
		}

		uapi, taken := answeringUAPI(t, 0)
		controller.serveUAPIRequest(1, uapi)
		synctest.Wait()
		select {
		case request := <-taken:
			t.Errorf("a change given up on landed: %q", request)
		default:
		}
	})
}

// A change taken just before the wait ran out has written to the engine, so the
// one who asked must hear how it went.
func TestAChangeTakenInTimeAnswersWithHowItWent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		controller := &Controller{uapiRequests: make(chan *uapiRequest, 1)}
		engine := quickEngine(controller)
		answered := make(chan error, 1)
		go func() { answered <- engine.Set("private_key=01\n") }()
		waitFor(t, "the change queued", func() bool { return len(controller.uapiRequests) == 1 })

		uapi, taken := answeringUAPI(t, 5*engine.wait)
		controller.serveUAPIRequest(1, uapi)
		<-taken
		if err := <-answered; err != nil {
			t.Errorf("Set = %v, want the engine's own answer", err)
		}
	})
}

// Once a change landed, what follows puts the engine back and must land even
// if the owner of the connection comes back to it late.
func TestAPutBackAfterAChangeThatLandedIsNotGivenUpOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		controller := &Controller{uapiRequests: make(chan *uapiRequest, 1)}
		engine := quickEngine(controller)
		uapi, taken := answeringUAPI(t, 0)
		answered := make(chan error, 1)
		go func() { answered <- engine.Set("private_key=01\n") }()
		waitFor(t, "the change queued", func() bool { return len(controller.uapiRequests) == 1 })
		controller.serveUAPIRequest(1, uapi)
		<-taken
		if err := <-answered; err != nil {
			t.Fatalf("the change failed: %v", err)
		}

		if err := engine.Set("private_key=00\n"); !errors.Is(err, errUAPIUnanswered) {
			t.Fatalf("Set = %v, want unanswered", err)
		}
		controller.serveUAPIRequest(1, uapi)
		select {
		case request := <-taken:
			if !strings.Contains(request, "private_key=00") {
				t.Errorf("the owner applied %q, want the put-back", request)
			}
		case <-time.After(time.Second):
			t.Error("the put-back never landed")
		}
	})
}

// Off the virtual clock: the exchange that follows reads the adapters of the
// machine, and on Linux a goroutine in that read stops a bubble's time.
func TestASilentSessionGoesBackToTheKeysItsServerKnows(t *testing.T) {
	installation := pqpsk.Installation{Private: pqpsk.Key{1}, Server: pqpsk.Key{2}, PSK: pqpsk.Key{3}}
	want := pqpsk.SwitchLines(installation.Private, installation.Server, installation.PSK)
	for _, test := range []struct {
		name  string
		state pqpsk.State
		goes  bool
	}{
		{"on ephemeral keys", pqpsk.StateActive, true},
		{"on its installation keys", pqpsk.StateFallback, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			near, far := net.Pipe()
			defer near.Close()
			asked := make(chan string, 1)
			go func() {
				reader := bufio.NewReader(far)
				var request strings.Builder
				for {
					line, err := reader.ReadString('\n')
					if err != nil || line == "\n" {
						break
					}
					request.WriteString(line)
				}
				_, _ = io.WriteString(far, "errno=0\n\n")
				asked <- request.String()
			}()

			controller := &Controller{installation: installation}
			controller.postQuantum.Store(int32(test.state))
			controller.returnToInstallation(&uapiConnection{connection: near, reader: bufio.NewReader(near)})

			if test.goes {
				if request := within.Receive(t, asked, "the return to the installation keys"); request != "set=1\n"+want {
					t.Errorf("asked %q", request)
				}
			} else if len(asked) != 0 {
				t.Errorf("asked %q", <-asked)
			}
			if went := pqpsk.State(controller.postQuantum.Load()) == pqpsk.StateOff; went != test.goes {
				t.Errorf("the exchange was called off: %v", went)
			}
		})
	}
}
