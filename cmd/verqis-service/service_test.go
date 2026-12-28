package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/parktest"
	"verqis-service/internal/route"
	"verqis-service/internal/rpc"
	"verqis-service/internal/tunnel"
	"verqis-service/internal/within"
)

func TestHandshakeSecondsTellsNeverFromAMoment(t *testing.T) {
	if got := handshakeSeconds(time.Time{}); got != 0 {
		t.Errorf("handshakeSeconds(zero) = %d, want 0", got)
	}

	moment := time.Unix(1756400000, 0)
	if got := handshakeSeconds(moment); got != 1756400000 {
		t.Errorf("handshakeSeconds(%v) = %d, want 1756400000", moment, got)
	}
}

// slowDown is a session coming down: it is down by [down], and its reset ends
// once [cleared] closes.
type slowDown struct {
	down    bool
	waited  time.Duration
	reset   bool
	cleared chan struct{}
}

func (s *slowDown) WaitForDisconnected(timeout time.Duration) bool {
	s.waited = timeout
	return s.down
}

func (s *slowDown) Reset() {
	s.reset = true
	<-s.cleared
}

func TestTheTunnelComesDownInWhatIsLeftOfTheStop(t *testing.T) {
	session := &slowDown{down: true}
	plan := stopPlan{by: time.Now().Add(shutdownGrace + resetGrace - 10*time.Second)}

	comeDown(session, plan)

	if session.waited > shutdownGrace-10*time.Second || session.waited < shutdownGrace-11*time.Second {
		t.Errorf("the tunnel was given %v after ten seconds of the stop had gone, want the %v left", session.waited, shutdownGrace-10*time.Second)
	}
	if session.reset {
		t.Error("a tunnel that came down was reset")
	}
}

func TestATunnelThatWouldNotComeDownIsClearedEvenWithNothingOfTheStopLeft(t *testing.T) {
	session := &slowDown{cleared: make(chan struct{})}
	close(session.cleared)
	stages := 0

	comeDown(session, stopPlan{by: time.Now().Add(-time.Second), staged: func() { stages++ }})

	if session.waited > 0 {
		t.Errorf("the tunnel was given %v with the stop over", session.waited)
	}
	if !session.reset {
		t.Error("a tunnel that never came down was left as it was")
	}
	if stages != 2 {
		t.Errorf("%d stages were told, want the wait and the reset", stages)
	}
}

func TestAStopThatHangsIsLeftBehind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stuck := make(chan struct{})
		defer close(stuck)
		began := time.Now()

		inTime(planStop(), func() { <-stuck })

		if waited := time.Since(began); waited != shutdownGrace+resetGrace+stopSlack {
			t.Errorf("a stop that never returns was waited for %v", waited)
		}
	})
}

func TestAStopThatEndsIsNotWaitedPastItsEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()

		inTime(planStop(), func() { time.Sleep(3 * time.Second) })

		if waited := time.Since(began); waited != 3*time.Second {
			t.Errorf("a stop of 3s was waited for %v", waited)
		}
	})
}

func TestThePauseLeftIsRoundedUpToTheMillisecond(t *testing.T) {
	for left, want := range map[time.Duration]int64{
		0:                                 0,
		time.Nanosecond:                   1,
		time.Millisecond:                  1,
		90*time.Second + time.Microsecond: 90001,
	} {
		if got := statusOf(tunnel.Snapshot{PauseLeft: left}).PauseLeftMillis; got != want {
			t.Errorf("pause left %v travelled as %d ms, want %d", left, got, want)
		}
	}
}

func TestTheStatusCountsTheProgramsOnlyOfAnAppBlockThatLeftSomeOut(t *testing.T) {
	keys := func(snapshot tunnel.Snapshot) map[string]any {
		encoded, err := json.Marshal(statusOf(snapshot))
		if err != nil {
			t.Fatalf("marshalling the status failed: %v", err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatalf("the status did not come back: %v", err)
		}
		return decoded
	}

	short := keys(tunnel.Snapshot{State: tunnel.StateConnected, AppBlock: killswitch.AppBlockActive, AppBlockNamed: 1, AppBlockAsked: 3})
	if short["appBlockNamed"] != 1.0 || short["appBlockAsked"] != 3.0 {
		t.Errorf("a short set travelled as %v of %v", short["appBlockNamed"], short["appBlockAsked"])
	}
	whole := keys(tunnel.Snapshot{State: tunnel.StateConnected, AppBlock: killswitch.AppBlockActive})
	for _, key := range []string{"appBlockNamed", "appBlockAsked"} {
		if _, present := whole[key]; present {
			t.Errorf("a set that names every program sent %s", key)
		}
	}
}

func TestTheStatusNamesTheEntryOnlyWhenTheSessionHasOne(t *testing.T) {
	entered := statusOf(tunnel.Snapshot{State: tunnel.StateConnected, Entry: netip.MustParseAddr("203.0.113.5")})
	if entered.Entry != "203.0.113.5" {
		t.Errorf("entry = %q, want 203.0.113.5", entered.Entry)
	}
	encoded, err := json.Marshal(statusOf(tunnel.Snapshot{State: tunnel.StateConnecting}))
	if err != nil {
		t.Fatalf("marshalling the status failed: %v", err)
	}
	if strings.Contains(string(encoded), `"entry"`) {
		t.Errorf("a session without an entry sent one: %s", encoded)
	}
}

// No controller: the refusal comes before one is reached.
func TestSubscribeRefusesParamsItCannotRead(t *testing.T) {
	server := rpc.NewServer()
	register(server, nil, nil)

	client, service := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go server.Serve(service)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"subscribe","params":5}`+"\n")

	line, err := bufio.NewReader(client).ReadBytes('\n')
	if err != nil {
		t.Fatalf("nothing came back: %v", err)
	}
	var response rpc.Response
	if err = json.Unmarshal(line, &response); err != nil {
		t.Fatalf("unreadable answer %q: %v", line, err)
	}
	if response.Error == nil || response.Error.Code != rpc.CodeInvalidParams {
		t.Errorf("error = %+v, want invalid params", response.Error)
	}
}

func TestAMethodIsAskedOnlyWithParamsThatRead(t *testing.T) {
	var asked []string
	method := decoding(func(_ *rpc.Conn, request rpc.KillSwitchParams) (any, error) {
		asked = append(asked, request.Mode)
		return nil, nil
	})

	for _, params := range []string{"", "{", "5"} {
		if _, err := method(nil, json.RawMessage(params)); err != rpc.ErrInvalidConfig {
			t.Errorf("params %q answered %v, want %v", params, err, rpc.ErrInvalidConfig)
		}
	}
	if _, err := method(nil, json.RawMessage(`{"mode":"soft"}`)); err != nil || !slices.Equal(asked, []string{"soft"}) {
		t.Errorf("the method was asked for %q: %v", asked, err)
	}
}

// The manager reports from its construction on, before the relay can read it
// and before anyone can have subscribed.
func TestAStateBroadcastBeforeTheManagerIsAttachedIsDropped(t *testing.T) {
	states := &stateRelay{server: rpc.NewServer()}
	states.broadcast()

	var reads atomic.Int32
	states.attach(func() tunnel.Snapshot {
		reads.Add(1)
		return tunnel.Snapshot{}
	})
	states.broadcast()
	if reads.Load() != 1 {
		t.Errorf("the attached manager was read %d times, want once", reads.Load())
	}
}

// A state broadcast while a subscriber's first state is still being read
// reaches it after that one, or the window would step back to the older state.
func TestTheFirstStateOfASubscriberComesBeforeTheBroadcastsAfterIt(t *testing.T) {
	server := rpc.NewServer()
	var state atomic.Value
	state.Store(tunnel.StateConnecting)
	reading, held := make(chan struct{}), make(chan struct{})
	var reads atomic.Int32
	states := &stateRelay{server: server, read: func() tunnel.Snapshot {
		snapshot := tunnel.Snapshot{State: state.Load().(tunnel.State)}
		if reads.Add(1) == 1 {
			close(reading)
			<-held
		}
		return snapshot
	}}
	register(server, nil, states)

	client, service := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go server.Serve(service)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":0,"method":"subscribe"}`+"\n")
	}()
	within.Receive(t, reading, "the first read of the state")
	state.Store(tunnel.StateConnected)
	go states.broadcast()
	for deadline := time.Now().Add(5 * time.Second); !parktest.Parked("(*stateRelay).broadcast(") && reads.Load() < 2; {
		if time.Now().After(deadline) {
			t.Fatal("the broadcast neither waited for the relay nor read the state")
		}
		time.Sleep(time.Millisecond)
	}
	close(held)

	lines := bufio.NewReader(client)
	var said []string
	for len(said) < 2 {
		line, err := lines.ReadBytes('\n')
		if err != nil {
			t.Fatalf("the service went quiet after %v: %v", said, err)
		}
		var message struct {
			Method string `json:"method"`
			Params struct {
				State string `json:"state"`
			} `json:"params"`
		}
		if err := json.Unmarshal(line, &message); err != nil {
			t.Fatalf("unreadable line %q: %v", line, err)
		}
		if message.Method == rpc.NotifyState {
			said = append(said, message.Params.State)
		}
	}
	if said[0] != string(tunnel.StateConnecting) || said[1] != string(tunnel.StateConnected) {
		t.Errorf("the subscriber heard %v", said)
	}
}

// The window asks for the samples on its call connection while it reads the
// events one, which must stay open: a new one would cut off what is queued.
func TestTheSamplesAreAskedForFromAnotherConnection(t *testing.T) {
	server := rpc.NewServer()
	states := &stateRelay{server: server, read: func() tunnel.Snapshot { return tunnel.Snapshot{} }}
	register(server, nil, states)
	dial := func() (*bufio.Reader, net.Conn) {
		client, service := net.Pipe()
		t.Cleanup(func() { client.Close() })
		go server.Serve(service)
		_ = client.SetDeadline(time.Now().Add(5 * time.Second))
		return bufio.NewReader(client), client
	}
	answer := func(lines *bufio.Reader) rpc.Response {
		for {
			line, err := lines.ReadBytes('\n')
			if err != nil {
				t.Fatalf("nothing came back: %v", err)
			}
			var response rpc.Response
			if err = json.Unmarshal(line, &response); err != nil {
				t.Fatalf("unreadable answer %q: %v", line, err)
			}
			if response.ID != nil {
				return response
			}
		}
	}

	events, eventsClient := dial()
	_, _ = io.WriteString(eventsClient, `{"jsonrpc":"2.0","id":0,"method":"subscribe","params":{"statistics":false}}`+"\n")
	var subscribed rpc.SubscribeResult
	if err := json.Unmarshal(answer(events).Result, &subscribed); err != nil {
		t.Fatalf("the subscription was not numbered: %v", err)
	}

	calls, callsClient := dial()
	_, _ = fmt.Fprintf(callsClient, `{"jsonrpc":"2.0","id":1,"method":"subscription.statistics","params":{"subscription":%d,"statistics":true}}`+"\n", subscribed.Subscription+1)
	if response := answer(calls); response.Error == nil || response.Error.Code != rpc.CodeInvalidParams {
		t.Errorf("a subscription nobody holds was answered %+v", response)
	}
	_, _ = fmt.Fprintf(callsClient, `{"jsonrpc":"2.0","id":2,"method":"subscription.statistics","params":{"subscription":%d,"statistics":true}}`+"\n", subscribed.Subscription)
	if response := answer(calls); response.Error != nil {
		t.Fatalf("the samples were refused: %+v", response.Error)
	}

	broadcastStatistics(server, tunnel.Statistics{ReceivedBytes: 1})
	line, err := events.ReadBytes('\n')
	if err != nil {
		t.Fatalf("nothing arrived: %v", err)
	}
	if !strings.Contains(string(line), rpc.NotifyStatistics) {
		t.Errorf("the subscriber was sent %q, want the samples", line)
	}
}

// portsOver serves [ports] on a method of its own, one pipe per caller.
func portsOver(t *testing.T, ports *localPorts) func(open []uint16) net.Conn {
	t.Helper()
	server := rpc.NewServer()
	server.Handle(rpc.MethodLocalPorts, decoding(func(conn *rpc.Conn, request rpc.LocalPortsParams) (any, error) {
		ports.set(conn, request.Ports)
		return struct{}{}, nil
	}))
	return func(open []uint16) net.Conn {
		client, service := net.Pipe()
		t.Cleanup(func() { client.Close() })
		go server.Serve(service)
		_ = client.SetDeadline(time.Now().Add(5 * time.Second))
		params, _ := json.Marshal(rpc.LocalPortsParams{Ports: open})
		_, _ = fmt.Fprintf(client, `{"jsonrpc":"2.0","id":1,"method":%q,"params":%s}`+"\n", rpc.MethodLocalPorts, params)
		if _, err := bufio.NewReader(client).ReadBytes('\n'); err != nil {
			t.Fatalf("no answer: %v", err)
		}
		return client
	}
}

// recordedPorts is what the kill switch was last told to open.
type recordedPorts struct {
	mutex sync.Mutex
	open  []uint16
	told  chan struct{}
}

func (r *recordedPorts) permit(ports []uint16) {
	r.mutex.Lock()
	r.open = ports
	r.mutex.Unlock()
	r.told <- struct{}{}
}

func (r *recordedPorts) last(t *testing.T) []uint16 {
	t.Helper()
	select {
	case <-r.told:
	case <-time.After(5 * time.Second):
		t.Fatal("the ports were never told")
	}
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return r.open
}

func TestThePortsOfAWindowGoneWithoutClosingThemAreClosed(t *testing.T) {
	recorded := &recordedPorts{told: make(chan struct{}, 4)}
	open := portsOver(t, &localPorts{
		permit: recorded.permit,
		admit:  func() (func(), error) { return func() {}, nil },
	})

	window := open([]uint16{48731})
	if ports := recorded.last(t); !slices.Equal(ports, []uint16{48731}) {
		t.Fatalf("opened %v", ports)
	}
	window.Close()

	if ports := recorded.last(t); len(ports) != 0 {
		t.Errorf("a window gone left %v open", ports)
	}
}

func TestTheWindowBeforeTakesNothingOfTheOneAfter(t *testing.T) {
	recorded := &recordedPorts{told: make(chan struct{}, 4)}
	dropped := make(chan struct{}, 4)
	open := portsOver(t, &localPorts{
		permit: recorded.permit,
		admit:  func() (func(), error) { return func() { dropped <- struct{}{} }, nil },
	})

	before := open([]uint16{48731})
	recorded.last(t)
	open([]uint16{48732})
	recorded.last(t)
	before.Close()

	select {
	case <-dropped:
	case <-time.After(5 * time.Second):
		t.Fatal("the drop of the window before never ran")
	}
	select {
	case <-recorded.told:
		t.Error("the window before closed the ports of the one after")
	default:
	}
}

type panickingListener struct{ net.Listener }

func (panickingListener) Accept() (net.Conn, error) { panic("something gave way") }

func TestAcceptingThatPanickedTellsTheOwner(t *testing.T) {
	deaf := make(chan error, 1)

	accept(rpc.NewServer(), panickingListener{}, deaf)

	select {
	case err := <-deaf:
		if !strings.Contains(err.Error(), "panic in accepting clients: something gave way") {
			t.Errorf("the owner heard %q", err)
		}
	default:
		t.Fatal("the owner was not told that nobody is accepting clients")
	}
}

func TestAcceptingThatEndedWithTheListenerIsNotDeaf(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no listener: %v", err)
	}
	_ = listener.Close()
	deaf := make(chan error, 1)

	accept(rpc.NewServer(), listener, deaf)

	select {
	case err := <-deaf:
		t.Errorf("a closed listener was reported as dead: %v", err)
	default:
	}
}

type flakyListener struct {
	net.Listener
	answers chan net.Conn
	failing int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failing > 0 {
		l.failing--
		return nil, errors.New("the instance would not connect")
	}
	connection, open := <-l.answers
	if !open {
		return nil, net.ErrClosed
	}
	return connection, nil
}

func TestAnInstanceThatFailedDoesNotEndAccepting(t *testing.T) {
	client, service := net.Pipe()
	t.Cleanup(func() { client.Close() })
	listener := &flakyListener{answers: make(chan net.Conn, 1), failing: 2}
	listener.answers <- service
	close(listener.answers)
	deaf := make(chan error, 1)

	go accept(rpc.NewServer(), listener, deaf)

	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"nothing"}`+"\n")
	if _, err := bufio.NewReader(client).ReadBytes('\n'); err != nil {
		t.Fatalf("the client after a failed instance was never served: %v", err)
	}
	select {
	case err := <-deaf:
		t.Errorf("a failed instance was reported as dead: %v", err)
	default:
	}
}

func TestARunOfFailuresTellsTheOwner(t *testing.T) {
	deaf := make(chan error, 1)

	accept(rpc.NewServer(), &flakyListener{failing: acceptFailureLimit}, deaf)

	select {
	case err := <-deaf:
		if !strings.Contains(err.Error(), "the instance would not connect") {
			t.Errorf("the owner heard %q", err)
		}
	default:
		t.Fatal("the owner was not told that nobody is accepting clients")
	}
}

func TestAFailureReachesTheClientByItsOwnWord(t *testing.T) {
	for failure, want := range map[error]string{
		fmt.Errorf("proxy: %w", tunnel.ErrPortUnavailable):                "port_unavailable",
		tunnel.ErrHandshakeTimeout:                                        "handshake_timeout",
		tunnel.ErrAdapterFailed:                                           "adapter_failed",
		tunnel.ErrAdapterBlocked:                                          "adapter_blocked",
		tunnel.ErrAdapterServiceOff:                                       "adapter_service_off",
		fmt.Errorf("%w: table 22097", tunnel.ErrRoutingConflict):          "routing_conflict",
		fmt.Errorf("%w: the first hop", tunnel.ErrServerUnresolved):       "server_unresolved",
		fmt.Errorf("%w: %w", tunnel.ErrSplitTunnel, errors.New("driver")): "split_tunnel_failed",
		errors.New("something nobody named"):                              "start_failed",
	} {
		if got := reasonOf(failure); got != want {
			t.Errorf("reasonOf(%v) = %q, want %q", failure, got, want)
		}
	}
}

func TestACallerPastTheLimitIsTurnedAway(t *testing.T) {
	listener := &flakyListener{answers: make(chan net.Conn, clientLimit+1)}
	for range clientLimit {
		client, service := net.Pipe()
		t.Cleanup(func() { client.Close() })
		listener.answers <- service
	}
	extra, service := net.Pipe()
	t.Cleanup(func() { extra.Close() })
	listener.answers <- service
	close(listener.answers)

	go accept(rpc.NewServer(), listener, make(chan error, 1))

	_ = extra.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("the caller past the limit was not hung up on: %v", err)
	}
}

// The log outlives the process, and so does whose it is: a restart must not
// hand the last session's log to every account until somebody connects.
func TestTheOwnerOutlivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owner.json")
	var before sessionOwner
	before.load(path)
	before.take("S-1-5-21-1-2-3-1001", 1)

	var after sessionOwner
	after.load(path)

	if after.sid != "S-1-5-21-1-2-3-1001" {
		t.Fatalf("the owner after a restart is %q", after.sid)
	}
}

func TestAnOwnerThatWouldNotBeWrittenIsWrittenOnceItCan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owner.json")
	if err := os.MkdirAll(filepath.Join(path, "inside"), 0o755); err != nil {
		t.Fatal(err)
	}
	var before sessionOwner
	before.writes.Pace = jsonstore.Pace{First: time.Millisecond, Last: time.Millisecond}
	before.reread = func(func() bool) {}
	before.load(path)
	before.take("S-1-5-21-1-2-3-1001", 1)
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}

	for deadline := time.Now().Add(2 * time.Second); before.writes.Owed(); {
		if time.Now().After(deadline) {
			t.Fatal("the owner was never written down")
		}
		time.Sleep(time.Millisecond)
	}
	var after sessionOwner
	after.load(path)
	if after.sid != "S-1-5-21-1-2-3-1001" {
		t.Fatalf("the owner after a restart is %q", after.sid)
	}
}

func TestAnOwnerStillOwedIsWrittenAsTheServiceCloses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owner.json")
	if err := os.MkdirAll(filepath.Join(path, "inside"), 0o755); err != nil {
		t.Fatal(err)
	}
	var before sessionOwner
	before.writes.Pace = jsonstore.Pace{First: time.Hour}
	before.reread = func(func() bool) {}
	before.load(path)
	before.take("S-1-5-21-1-2-3-1001", 1)
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}

	before.settle()

	var after sessionOwner
	after.load(path)
	if after.sid != "S-1-5-21-1-2-3-1001" {
		t.Fatalf("the owner after a restart is %q", after.sid)
	}
}

func TestAnOwnerThatWouldNotReadIsReadAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owner.json")
	var before sessionOwner
	before.load(path)
	before.take("S-1-5-21-1-2-3-1001", 1)
	if err := os.Rename(path, path+".aside"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "inside"), 0o755); err != nil {
		t.Fatal(err)
	}

	var after sessionOwner
	var reread func() bool
	after.reread = func(read func() bool) { reread = read }
	after.load(path)
	if !after.unread || reread == nil {
		t.Fatal("an owner that would not read counts as no owner")
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".aside", path); err != nil {
		t.Fatal(err)
	}

	if !reread() || after.unread || after.sid != "S-1-5-21-1-2-3-1001" {
		t.Errorf("the owner read again is %q, unread %v", after.sid, after.unread)
	}
}

func TestAnOwnerTakenMeanwhileOutranksTheReadAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owner.json")
	if err := os.MkdirAll(filepath.Join(path, "inside"), 0o755); err != nil {
		t.Fatal(err)
	}
	var taken sessionOwner
	var reread func() bool
	taken.reread = func(read func() bool) { reread = read }
	taken.writes.Pace = jsonstore.Pace{First: time.Hour}
	taken.load(path)
	taken.take("S-1-5-21-1-2-3-1002", 1)
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := jsonstore.Save(path, ownerRecord{SID: "S-1-5-21-1-2-3-1001"}); err != nil {
		t.Fatal(err)
	}

	if !reread() || taken.sid != "S-1-5-21-1-2-3-1002" {
		t.Errorf("the owner after the late read is %q, want the one taken meanwhile", taken.sid)
	}
}

func TestNoOwnerWrittenIsNoOwner(t *testing.T) {
	var fresh sessionOwner
	fresh.load(filepath.Join(t.TempDir(), "owner.json"))

	if fresh.sid != "" {
		t.Fatalf("a service never started from owns %q", fresh.sid)
	}
}

// A start of another account that a stop overtook before the manager let it
// through leaves the log with the account whose session it is.
func TestAStartAStopOvertookLeavesTheOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owner.json")
	var before sessionOwner
	before.load(path)
	before.take("S-1-5-21-1-2-3-1001", 1)

	before.take("S-1-5-21-1-2-3-1002", 0)

	if before.sid != "S-1-5-21-1-2-3-1001" {
		t.Errorf("the owner is %q", before.sid)
	}
	var after sessionOwner
	after.load(path)
	if after.sid != "S-1-5-21-1-2-3-1001" {
		t.Errorf("the owner after a restart is %q", after.sid)
	}
}

func TestAnEarlierStartAnsweredLateLeavesTheLaterOwner(t *testing.T) {
	var owner sessionOwner
	owner.take("S-1-5-21-1-2-3-1002", 2)

	owner.take("S-1-5-21-1-2-3-1001", 1)

	if owner.sid != "S-1-5-21-1-2-3-1002" {
		t.Errorf("the owner is %q, want the account of the later start", owner.sid)
	}
}

func TestTheFamiliesAreSizedApartOnlyWhereTheyDiffer(t *testing.T) {
	for _, tc := range []struct {
		sizes, want route.Sizes
	}{
		{route.Sizes{IPv4: 1420, IPv6: 1400}, route.Sizes{IPv4: 1420, IPv6: 1400}},
		{route.Sizes{IPv4: 1420, IPv6: 1420}, route.Sizes{}},
		{route.Sizes{IPv4: 1420}, route.Sizes{}},
	} {
		if got := apartOnly(tc.sizes); got != tc.want {
			t.Errorf("%+v: %+v, want %+v", tc.sizes, got, tc.want)
		}
	}
}
