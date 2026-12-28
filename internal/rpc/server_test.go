package rpc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"verqis-service/internal/within"
)

func dial(t *testing.T, server *Server) (*bufio.Reader, net.Conn) {
	t.Helper()
	client, service := net.Pipe()
	go server.Serve(service)
	t.Cleanup(func() { client.Close() })
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	return bufio.NewReader(client), client
}

func read(t *testing.T, reader *bufio.Reader) Response {
	t.Helper()
	line, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("nothing came back: %v", err)
	}
	var response Response
	if err = json.Unmarshal(line, &response); err != nil {
		t.Fatalf("unreadable answer %q: %v", line, err)
	}
	return response
}

func TestCallReturnsResult(t *testing.T) {
	server := NewServer()
	server.Handle(MethodVersion, func(*Conn, json.RawMessage) (any, error) {
		return VersionResult{Protocol: ProtocolVersion, Service: "20261206-120000"}, nil
	})
	reader, client := dial(t, server)

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":7,"method":"version"}`+"\n")
	response := read(t, reader)

	if string(response.ID) != "7" {
		t.Errorf("id = %s, want 7", response.ID)
	}
	var result VersionResult
	if err := json.Unmarshal(response.Result, &result); err != nil {
		t.Fatalf("unreadable result: %v", err)
	}
	if result.Protocol != ProtocolVersion {
		t.Errorf("protocol = %d, want %d", result.Protocol, ProtocolVersion)
	}
}

func TestFragmentedLineIsOneMessage(t *testing.T) {
	server := NewServer()
	server.Handle(MethodStatus, func(*Conn, json.RawMessage) (any, error) {
		return StatusResult{State: "disconnected"}, nil
	})
	reader, client := dial(t, server)

	for _, piece := range []string{`{"jsonrpc":"2.0",`, `"id":1,"method":`, `"tunnel.status"}`, "\n"} {
		if _, err := io.WriteString(client, piece); err != nil {
			t.Fatalf("write failed: %v", err)
		}
	}

	if response := read(t, reader); response.Error != nil {
		t.Errorf("unexpected error: %v", response.Error)
	}
}

func TestTwoMessagesInOneWrite(t *testing.T) {
	server := NewServer()
	server.Handle(MethodStop, func(*Conn, json.RawMessage) (any, error) { return struct{}{}, nil })
	reader, client := dial(t, server)

	_, _ = io.WriteString(client,
		`{"jsonrpc":"2.0","id":1,"method":"tunnel.stop"}`+"\n"+
			`{"jsonrpc":"2.0","id":2,"method":"tunnel.stop"}`+"\n")

	if first := read(t, reader); string(first.ID) != "1" {
		t.Errorf("first id = %s", first.ID)
	}
	if second := read(t, reader); string(second.ID) != "2" {
		t.Errorf("second id = %s", second.ID)
	}
}

func TestGarbageLineKeepsTheConnection(t *testing.T) {
	server := NewServer()
	server.Handle(MethodStop, func(*Conn, json.RawMessage) (any, error) { return struct{}{}, nil })
	reader, client := dial(t, server)

	_, _ = io.WriteString(client, "this is not json\n")
	if response := read(t, reader); response.Error == nil || response.Error.Code != CodeParse {
		t.Fatalf("garbage was answered with %+v", response.Error)
	}

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":3,"method":"tunnel.stop"}`+"\n")
	if response := read(t, reader); response.Error != nil {
		t.Errorf("the connection did not survive: %v", response.Error)
	}
}

func TestUnknownMethodIsReported(t *testing.T) {
	reader, client := dial(t, NewServer())

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"tunnel.teleport"}`+"\n")

	response := read(t, reader)
	if response.Error == nil || response.Error.Code != CodeMethodNotFound {
		t.Errorf("error = %+v, want method not found", response.Error)
	}
}

func TestFailureCarriesItsReason(t *testing.T) {
	server := NewServer()
	server.Handle(MethodStart, func(*Conn, json.RawMessage) (any, error) { return nil, ErrInvalidConfig })
	reader, client := dial(t, server)

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"tunnel.start"}`+"\n")

	response := read(t, reader)
	if response.Error == nil {
		t.Fatal("a failure came back as success")
	}
	if response.Error.Code != CodeInvalidConfig {
		t.Errorf("code = %d, want %d", response.Error.Code, CodeInvalidConfig)
	}
	if response.Error.Data == nil || response.Error.Data.Reason != "invalid_config" {
		t.Errorf("data = %+v, want the reason", response.Error.Data)
	}
}

func TestUnexpectedErrorIsHidden(t *testing.T) {
	server := NewServer()
	server.Handle(MethodStart, func(*Conn, json.RawMessage) (any, error) {
		return nil, errors.New("invalid key: \"gYh65aoeHjOPUQbLAZQnnJgHnd2ljBDuJNjekrDUn5Y=\"")
	})
	reader, client := dial(t, server)

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"tunnel.start"}`+"\n")

	response := read(t, reader)
	if response.Error == nil || response.Error.Code != CodeInternal {
		t.Fatalf("error = %+v, want an internal error", response.Error)
	}
	if response.Error.Message != "internal error" {
		t.Errorf("message = %q, it should say nothing", response.Error.Message)
	}
}

func TestNotificationNeedsNoAnswer(t *testing.T) {
	server := NewServer()
	answered := make(chan struct{}, 1)
	server.Handle(MethodStop, func(*Conn, json.RawMessage) (any, error) {
		answered <- struct{}{}
		return struct{}{}, nil
	})
	reader, client := dial(t, server)

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","method":"tunnel.stop"}`+"\n")
	within.Receive(t, answered, "the stop being handled")

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":9,"method":"tunnel.stop"}`+"\n")
	if response := read(t, reader); string(response.ID) != "9" {
		t.Errorf("the notification was answered: got id %s", response.ID)
	}
}

func TestBroadcastReachesSubscribers(t *testing.T) {
	server := NewServer()
	server.Handle(MethodSubscribe, func(conn *Conn, _ json.RawMessage) (any, error) {
		server.Subscribe(conn, true, "")
		return struct{}{}, nil
	})
	reader, client := dial(t, server)

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"subscribe"}`+"\n")
	read(t, reader)

	// net.Pipe is synchronous and nothing reads yet: this returns only if queued.
	server.Broadcast(NotifyStatistics, StatisticsParams{ReceivedBytes: 10, SentBytes: 20})

	line, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("no notification: %v", err)
	}
	var notification Request
	if err = json.Unmarshal(line, &notification); err != nil {
		t.Fatalf("unreadable notification: %v", err)
	}
	if notification.Method != NotifyStatistics {
		t.Errorf("method = %q", notification.Method)
	}
	if notification.ID != nil {
		t.Errorf("a notification carried an id: %s", notification.ID)
	}
	var params StatisticsParams
	if err = json.Unmarshal(notification.Params, &params); err != nil {
		t.Fatalf("unreadable params: %v", err)
	}
	if params.ReceivedBytes != 10 || params.SentBytes != 20 {
		t.Errorf("counters = %+v", params)
	}
}

func TestANotificationToOneIsFramedAsABroadcastIs(t *testing.T) {
	server := NewServer()
	sample := StatisticsParams{ReceivedBytes: 10, SentBytes: 20}
	refused := make(chan error, 1)
	server.Handle(MethodSubscribe, func(conn *Conn, _ json.RawMessage) (any, error) {
		server.Subscribe(conn, true, "")
		refused <- conn.Notify(NotifyStatistics, make(chan int))
		return struct{}{}, conn.Notify(NotifyStatistics, sample)
	})
	reader, client := dial(t, server)

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"subscribe"}`+"\n")
	direct, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("no notification: %v", err)
	}
	read(t, reader)
	server.Broadcast(NotifyStatistics, sample)
	broadcast, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("no broadcast: %v", err)
	}

	var one, every Notification
	if json.Unmarshal(direct, &one) != nil || json.Unmarshal(broadcast, &every) != nil {
		t.Fatalf("unreadable notifications %s and %s", direct, broadcast)
	}
	if one.Method != every.Method || !bytes.Equal(one.Params, every.Params) || one.Seq >= every.Seq {
		t.Errorf("one gets %s, every subscriber %s", direct, broadcast)
	}
	if err := within.Receive(t, refused, "the refusal of params that do not encode"); err == nil {
		t.Error("params that do not encode were sent to one without an error")
	}
}

// A window subscribed twice over hears one broadcast on both connections and
// tells it apart from the next by its number.
func TestOneBroadcastCarriesOneNumberOnEveryConnection(t *testing.T) {
	server := NewServer()
	server.Handle(MethodSubscribe, func(conn *Conn, _ json.RawMessage) (any, error) {
		server.Subscribe(conn, true, "")
		return struct{}{}, conn.Notify(NotifyState, StatusResult{State: "connected"})
	})
	numbers := func(reader *bufio.Reader, count int) []uint64 {
		t.Helper()
		var seen []uint64
		for len(seen) < count {
			line, err := reader.ReadBytes('\n')
			if err != nil {
				t.Fatalf("nothing came back: %v", err)
			}
			var notification Notification
			if err := json.Unmarshal(line, &notification); err != nil {
				t.Fatalf("unreadable line %q: %v", line, err)
			}
			if notification.Method != "" {
				seen = append(seen, notification.Seq)
			}
		}
		return seen
	}
	before, beforeClient := dial(t, server)
	_, _ = io.WriteString(beforeClient, `{"jsonrpc":"2.0","id":0,"method":"subscribe"}`+"\n")
	first := numbers(before, 1)
	after, afterClient := dial(t, server)
	_, _ = io.WriteString(afterClient, `{"jsonrpc":"2.0","id":0,"method":"subscribe"}`+"\n")
	second := numbers(after, 1)

	server.Broadcast(NotifyError, ErrorParams{Reason: "start_failed"})
	server.Broadcast(NotifyError, ErrorParams{Reason: "start_failed"})

	onBefore, onAfter := numbers(before, 2), numbers(after, 2)
	if !reflect.DeepEqual(onBefore, onAfter) || onBefore[0] == onBefore[1] {
		t.Errorf("the two connections heard %v and %v", onBefore, onAfter)
	}
	if first[0] == second[0] || slices.Contains(onBefore, first[0]) || slices.Contains(onBefore, second[0]) {
		t.Errorf("the states each connection started with are numbered %v and %v beside %v", first, second, onBefore)
	}
}

// net.Pipe is unbuffered, so a client that never reads stands for a full pipe.
func TestASubscriberThatStoppedReadingDoesNotHoldBroadcast(t *testing.T) {
	server := NewServer()
	server.Handle(MethodSubscribe, func(conn *Conn, _ json.RawMessage) (any, error) {
		server.Subscribe(conn, true, "")
		return struct{}{}, nil
	})

	client, service := net.Pipe()
	defer client.Close()
	served := make(chan struct{})
	go func() {
		defer close(served)
		server.Serve(service)
	}()

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"subscribe"}`+"\n")
	// The answer is read, nothing after it is.
	read(t, bufio.NewReader(client))

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range outboundDepth * 4 {
			server.Broadcast(NotifyStatistics, StatisticsParams{ReceivedBytes: 1})
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Broadcast waited for a client that is not reading")
	}

	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not dropped")
	}
	server.mu.RLock()
	remaining := len(server.subscribers)
	server.mu.RUnlock()
	if remaining != 0 {
		t.Errorf("%d subscribers left", remaining)
	}
}

func TestARelayReachesOneOwnerOnly(t *testing.T) {
	server := NewServer()
	server.Handle(MethodSubscribe, func(conn *Conn, params json.RawMessage) (any, error) {
		owner := ""
		_ = json.Unmarshal(params, &owner)
		server.Subscribe(conn, true, owner)
		return struct{}{}, nil
	})

	mine, mineClient := dial(t, server)
	_, _ = io.WriteString(mineClient, `{"jsonrpc":"2.0","id":1,"method":"subscribe","params":"S-1-5-21-1"}`+"\n")
	read(t, mine)

	theirs, theirsClient := dial(t, server)
	_, _ = io.WriteString(theirsClient, `{"jsonrpc":"2.0","id":1,"method":"subscribe","params":"S-1-5-21-2"}`+"\n")
	read(t, theirs)

	server.BroadcastTo("S-1-5-21-1", NotifyReload, map[string]string{"marker": "mine"})

	line, err := mine.ReadBytes('\n')
	if err != nil {
		t.Fatalf("the sender's own window heard nothing: %v", err)
	}
	if !strings.Contains(string(line), `"mine"`) {
		t.Errorf("the relay carried %q", line)
	}

	server.BroadcastTo("S-1-5-21-2", NotifyReload, map[string]string{"marker": "theirs"})

	_ = theirsClient.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err = theirs.ReadBytes('\n')
	if err != nil {
		t.Fatalf("the other account heard nothing: %v", err)
	}
	if !strings.Contains(string(line), `"theirs"`) {
		t.Errorf("the other account was handed %q before its own", line)
	}
}

func TestStatisticsGoOnlyToWhoeverAskedForThem(t *testing.T) {
	server := NewServer()
	server.Handle(MethodSubscribe, func(conn *Conn, params json.RawMessage) (any, error) {
		wanted := SubscribeParams{}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &wanted)
		}
		server.Subscribe(conn, wanted.Wanted(), "")
		return struct{}{}, nil
	})

	service, client := net.Pipe()
	go server.Serve(service)
	defer client.Close()

	reader := bufio.NewReader(client)
	_, _ = io.WriteString(client,
		`{"jsonrpc":"2.0","id":1,"method":"subscribe","params":{"statistics":false}}`+"\n")
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("the subscription was not answered: %v", err)
	}

	server.BroadcastStatistics(NotifyStatistics, StatisticsParams{ReceivedBytes: 1})
	server.Broadcast(NotifyState, StatusResult{State: "connected"})

	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("nothing arrived at all: %v", err)
	}
	if !strings.Contains(line, NotifyState) {
		t.Fatalf("the first notification was %q, want the state", line)
	}
}

// A subscription is changed in place: a new one would cut off what the old
// connection still holds.
func TestTheSamplesAreTurnedOnForTheSubscriptionThatIsOpen(t *testing.T) {
	server := NewServer()
	server.Handle(MethodSubscribe, func(conn *Conn, _ json.RawMessage) (any, error) {
		return SubscribeResult{Subscription: server.Subscribe(conn, false, "alice")}, nil
	})
	reader, client := dial(t, server)
	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"subscribe"}`+"\n")
	var subscribed SubscribeResult
	if err := json.Unmarshal(read(t, reader).Result, &subscribed); err != nil || subscribed.Subscription == 0 {
		t.Fatalf("the subscription came back as %+v (%v)", subscribed, err)
	}

	if server.WantStatistics(subscribed.Subscription, "bob", true) {
		t.Error("another account changed the subscription")
	}
	if server.WantStatistics(subscribed.Subscription+1, "alice", true) {
		t.Error("a subscription nobody holds was changed")
	}
	if !server.WantStatistics(subscribed.Subscription, "alice", true) {
		t.Fatal("the open subscription was not found")
	}

	server.BroadcastStatistics(NotifyStatistics, StatisticsParams{ReceivedBytes: 1})
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("nothing arrived: %v", err)
	}
	if !strings.Contains(line, NotifyStatistics) {
		t.Errorf("the subscriber was sent %q, want the samples", line)
	}
}

func TestSilenceMeansTheSamplesAreWanted(t *testing.T) {
	wanted := SubscribeParams{}
	if err := json.Unmarshal([]byte(`{}`), &wanted); err != nil {
		t.Fatalf("empty params did not parse: %v", err)
	}
	if !wanted.Wanted() {
		t.Fatal("a subscriber that said nothing was taken to refuse the samples")
	}
}

func TestATooLongMessageIsAnswered(t *testing.T) {
	reader, client := dial(t, NewServer())

	go func() {
		_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"tunnel.start","params":"`)
		_, _ = client.Write(bytes.Repeat([]byte("x"), maxMessageSize+1))
	}()

	response := read(t, reader)
	if response.Error == nil || response.Error.Code != CodeParse {
		t.Fatalf("error = %+v, want a parse error", response.Error)
	}
	if !strings.Contains(response.Error.Message, "too long") {
		t.Errorf("message = %q, want it to name the length", response.Error.Message)
	}
}

func TestALongCallLeavesTheConnectionReadingShortOnes(t *testing.T) {
	server := NewServer()
	var lengths []int
	server.Handle(MethodStart, func(_ *Conn, params json.RawMessage) (any, error) {
		lengths = append(lengths, len(params))
		return struct{}{}, nil
	})
	reader, client := dial(t, server)

	long := `"` + strings.Repeat("x", 3*readBufferSize) + `"`
	go func() {
		_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"tunnel.start","params":`+long+"}\r\n")
		_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":2,"method":"tunnel.start","params":"y"}`+"\n")
	}()

	for want := 1; want <= 2; want++ {
		if response := read(t, reader); response.Error != nil || string(response.ID) != fmt.Sprint(want) {
			t.Fatalf("answer %d = %+v", want, response)
		}
	}
	if want := []int{len(long), 3}; !reflect.DeepEqual(lengths, want) {
		t.Errorf("params lengths = %v, want %v", lengths, want)
	}
}

func TestTheLastLineWithoutALineEndIsCalled(t *testing.T) {
	server := NewServer()
	called := make(chan struct{})
	server.Handle(MethodStop, func(*Conn, json.RawMessage) (any, error) {
		close(called)
		return nil, nil
	})
	service, client := net.Pipe()
	go server.Serve(service)

	go func() {
		_, _ = io.WriteString(client, `{"jsonrpc":"2.0","method":"tunnel.stop"}`)
		_ = client.Close()
	}()

	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("the line cut by the hang-up was never called")
	}
}

// blockingStream holds every write until a write deadline is set.
type blockingStream struct {
	written  chan int
	deadline chan time.Time
}

func (s *blockingStream) Write(p []byte) (int, error) {
	select {
	case s.written <- len(p):
	default:
	}
	select {
	case <-s.deadline:
		return 0, errors.New("i/o timeout")
	case <-time.After(10 * time.Second):
		return 0, errors.New("the test gave up before the deadline did")
	}
}

func (s *blockingStream) Read([]byte) (int, error) { return 0, io.EOF }
func (s *blockingStream) Close() error             { return nil }

func (s *blockingStream) SetWriteDeadline(when time.Time) error {
	if when.IsZero() {
		return nil
	}
	select {
	case s.deadline <- when:
	default:
	}
	return nil
}

func TestALongMessageIsWrittenUnderTheDeadline(t *testing.T) {
	stream := &blockingStream{
		written:  make(chan int, 1),
		deadline: make(chan time.Time, 1),
	}
	connection := newConn(stream, nil)

	long := make([]byte, 64*1024)
	for at := range long {
		long[at] = 'x'
	}
	connection.outbound <- long

	done := make(chan struct{})
	go func() {
		connection.pump()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the writer waited on a client that was never going to read")
	}
	if size := within.Receive(t, stream.written, "the stream being written"); size < len(long) {
		t.Errorf("the stream was handed %d bytes, want the whole message", size)
	}
}

func TestAClientThatHangsUpEndsTheCallInHand(t *testing.T) {
	server := NewServer()
	started := make(chan struct{})
	ended := make(chan error, 1)
	server.Handle(MethodVersion, func(conn *Conn, _ json.RawMessage) (any, error) {
		close(started)
		<-conn.Context().Done()
		ended <- conn.Context().Err()
		return nil, nil
	})
	_, client := dial(t, server)

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"version"}`+"\n")
	within.Receive(t, started, "the call starting")
	client.Close()

	select {
	case err := <-ended:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("the call ended on %v, want the connection's end", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the call ran on after its client had gone")
	}
}

func TestAClientFarAheadOfTheCallInHandIsClosed(t *testing.T) {
	server := NewServer()
	started := make(chan struct{}, 1)
	ended := make(chan error, readAhead+2)
	server.Handle(MethodVersion, func(conn *Conn, _ json.RawMessage) (any, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-conn.Context().Done()
		ended <- conn.Context().Err()
		return nil, nil
	})
	client, service := net.Pipe()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	served := make(chan struct{})
	go func() {
		server.Serve(service)
		close(served)
	}()

	call := `{"jsonrpc":"2.0","id":1,"method":"version"}` + "\n"
	_, _ = io.WriteString(client, call)
	within.Receive(t, started, "the call starting")
	for range readAhead + 1 {
		if _, err := io.WriteString(client, call); err != nil {
			break
		}
	}

	select {
	case err := <-ended:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("the call ended on %v, want the connection's end", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the call in hand ran on behind a full queue")
	}
	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("the connection was still served")
	}
	if late := len(ended); late != 0 {
		t.Errorf("%d calls queued behind the closing ran anyway", late)
	}
}

// twoPassLine is how a result and a notification were framed before the body was encoded once.
func twoPassLine(t testing.TB, message func(encoded json.RawMessage) any, body any) []byte {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(message(encoded))
	if err != nil {
		t.Fatal(err)
	}
	return append(line, '\n')
}

type framedBody struct {
	Name  string   `json:"name"`
	Lines []string `json:"lines,omitempty"`
	Count *int     `json:"count"`
}

func framingBodies() map[string]any {
	one := 1
	return map[string]any{
		"nil":      nil,
		"number":   42,
		"float":    1.5e21,
		"string":   "<a href=\"x\">&</a>\u2028",
		"struct":   framedBody{Name: "<b>&", Lines: []string{"a", "\u00e9", "\x00"}, Count: &one},
		"nilField": framedBody{},
		"map":      map[string]any{"b": 1, "a": []int{}},
		"raw":      json.RawMessage(" { \"x\" : \"<\" } "),
		"empty":    []string{},
	}
}

func TestResultAndNotificationFramesKeepTheBytesOfTheTwoPassEncoding(t *testing.T) {
	for name, body := range framingBodies() {
		t.Run(name, func(t *testing.T) {
			var numbers atomic.Uint64
			got, err := notification(&numbers, "event", body)
			if err != nil {
				t.Fatal(err)
			}
			want := twoPassLine(t, func(encoded json.RawMessage) any {
				return Notification{Version: "2.0", Method: "event", Params: encoded, Seq: 1}
			}, body)
			if !bytes.Equal(got, want) {
				t.Fatalf("notification %s, want %s", got, want)
			}

			frame, err := json.Marshal(resultFrame{Version: "2.0", ID: json.RawMessage(`7`), Result: body})
			if err != nil {
				t.Fatal(err)
			}
			want = twoPassLine(t, func(encoded json.RawMessage) any {
				return Response{Version: "2.0", ID: json.RawMessage(`7`), Result: encoded}
			}, body)
			if !bytes.Equal(append(frame, '\n'), want) {
				t.Fatalf("result %s, want %s", frame, want)
			}
		})
	}
}

func TestAnUnencodableBodyIsRefusedByBothFrames(t *testing.T) {
	var numbers atomic.Uint64
	if _, err := notification(&numbers, "event", make(chan int)); err == nil {
		t.Fatal("an unencodable notification was framed")
	}
	if _, err := json.Marshal(resultFrame{Version: "2.0", Result: make(chan int)}); err == nil {
		t.Fatal("an unencodable result was framed")
	}
}

func BenchmarkFramingALogOfLines(b *testing.B) {
	lines := make([]string, 2048)
	for index := range lines {
		lines[index] = fmt.Sprintf("2026-12-17T10:00:00Z info tunnel: session %d moved to <server-%d> & stayed", index, index)
	}
	body := map[string]any{"lines": lines}
	b.Run("two passes", func(b *testing.B) {
		for b.Loop() {
			encoded, _ := json.Marshal(body)
			line, _ := json.Marshal(Response{Version: "2.0", ID: json.RawMessage(`7`), Result: encoded})
			_ = append(line, '\n')
		}
	})
	b.Run("one pass", func(b *testing.B) {
		for b.Loop() {
			line, _ := json.Marshal(resultFrame{Version: "2.0", ID: json.RawMessage(`7`), Result: body})
			_ = append(line, '\n')
		}
	})
}
