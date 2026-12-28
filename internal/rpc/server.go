package rpc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"verqis-service/internal/logging"
)

// maxMessageSize fits the geo tables, three megabytes of base64.
const maxMessageSize = 8 << 20

// readBufferSize holds a usual call whole, a longer line is gathered apart.
const readBufferSize = 4096

// outboundDepth is how far a subscriber may fall behind before it is dropped,
// because a write into a full pipe would block.
const outboundDepth = 64

// writeTimeout keeps the writer goroutine from waiting on a pipe nobody drains.
const writeTimeout = 5 * time.Second

// readAhead is how many lines wait behind a method still running. The reader
// keeps reading past them so a client that left is noticed, and a client further
// ahead is closed.
const readAhead = 4

// Method handles one call. Returning a [*Failure] reaches the client as that
// failure, any other error becomes CodeInternal.
type Method func(conn *Conn, params json.RawMessage) (any, error)

// Conn is one client connection. All writes are queued and drained by its own
// goroutine, so a notification costs the tunnel a channel send.
type Conn struct {
	stream   io.ReadWriteCloser
	outbound chan []byte
	// numbers is the server's, shared by every connection it serves.
	numbers *atomic.Uint64

	// ctx ends when the client is gone, which a long method stops for.
	ctx    context.Context
	cancel context.CancelFunc

	closeOnce sync.Once
	closed    chan struct{}

	// finishing lets the writer empty the queue, so a late answer is not lost.
	finishOnce sync.Once
	finishing  chan struct{}
	stopped    chan struct{}
}

func newConn(stream io.ReadWriteCloser, numbers *atomic.Uint64) *Conn {
	ctx, cancel := context.WithCancel(context.Background())
	return &Conn{
		ctx:       ctx,
		cancel:    cancel,
		stream:    stream,
		numbers:   numbers,
		outbound:  make(chan []byte, outboundDepth),
		closed:    make(chan struct{}),
		finishing: make(chan struct{}),
		stopped:   make(chan struct{}),
	}
}

// Context ends when the client hangs up or the connection is closed. Work that
// must outlive the window does not derive from it.
func (c *Conn) Context() context.Context { return c.ctx }

// Stream is the transport's connection, for identifying the caller.
func (c *Conn) Stream() io.ReadWriteCloser { return c.stream }

// Notify sends one notification to one connection. Broadcasts go through
// [Server.push].
func (c *Conn) Notify(method string, params any) error {
	line, err := notification(c.numbers, method, params)
	if err != nil {
		return err
	}
	c.send(line)
	return nil
}

// notification is the framed line of one notification, under the next number.
func notification(numbers *atomic.Uint64, method string, params any) ([]byte, error) {
	line, err := json.Marshal(notificationFrame{Version: "2.0", Method: method, Params: params, Seq: numbers.Add(1)})
	if err != nil {
		return nil, err
	}
	return append(line, '\n'), nil
}

// notificationFrame and resultFrame encode like [Notification] and [Response]
// but take the body as it is, so it is written once instead of twice.
type notificationFrame struct {
	Version string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
	Seq     uint64 `json:"seq"`
}

type resultFrame struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result"`
}

// write queues one message, its error concerns encoding only.
func (c *Conn) write(message any) error {
	line, err := json.Marshal(message)
	if err != nil {
		return err
	}
	c.send(append(line, '\n'))
	return nil
}

// send never blocks: a client whose queue is full is closed.
func (c *Conn) send(line []byte) {
	select {
	case c.outbound <- line:
	case <-c.closed:
	default:
		c.Close()
	}
}

func (c *Conn) ended() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func (c *Conn) Close() {
	c.closeOnce.Do(func() {
		c.cancel()
		close(c.closed)
		_ = c.stream.Close()
	})
}

// finishWriting lets the writer flush what is queued, waiting at most one write
// deadline.
func (c *Conn) finishWriting() {
	c.finishOnce.Do(func() { close(c.finishing) })

	timer := time.NewTimer(writeTimeout)
	defer timer.Stop()
	select {
	case <-c.stopped:
	case <-timer.C:
	}
}

// pump is the only writer of the stream and batches queued messages into one write.
func (c *Conn) pump() {
	defer logging.Recover("the writer of an RPC connection")
	defer close(c.stopped)
	defer c.Close()

	writer := bufio.NewWriter(c.stream)
	for {
		select {
		case line := <-c.outbound:
			if !c.drain(writer, line) {
				return
			}
		case <-c.finishing:
			c.drainQueued(writer)
			return
		case <-c.closed:
			return
		}
	}
}

func (c *Conn) drainQueued(writer *bufio.Writer) {
	for {
		select {
		case line := <-c.outbound:
			if !c.drain(writer, line) {
				return
			}
		default:
			return
		}
	}
}

// drain sets the deadline before writing: bufio hands a line longer than its buffer
// to the stream inside Write.
func (c *Conn) drain(writer *bufio.Writer, line []byte) bool {
	c.deadline(time.Now().Add(writeTimeout))
	defer c.deadline(time.Time{})

	for {
		if _, err := writer.Write(line); err != nil {
			return false
		}
		select {
		case line = <-c.outbound:
			continue
		default:
		}
		break
	}
	return writer.Flush() == nil
}

// deadline applies where the stream supports it, test streams do not.
func (c *Conn) deadline(when time.Time) {
	if stream, ok := c.stream.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = stream.SetWriteDeadline(when)
	}
}

type Server struct {
	methods     map[string]Method
	mu          sync.RWMutex
	subscribers map[*Conn]subscription
	numbers     atomic.Uint64
	// lastSubscription is under mu.
	lastSubscription uint64
}

// subscription is whether a subscriber wants statistics, and the opaque owner that
// keeps relayed messages within one account.
type subscription struct {
	number     uint64
	statistics bool
	owner      string
}

func NewServer() *Server {
	return &Server{
		methods:     make(map[string]Method),
		subscribers: make(map[*Conn]subscription),
	}
}

func (s *Server) Handle(name string, method Method) {
	s.methods[name] = method
}

// Subscribe turns a connection into an event stream and answers its number.
// Calling it again changes [statistics] alone.
func (s *Server) Subscribe(conn *Conn, statistics bool, owner string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	number := s.subscribers[conn].number
	if number == 0 {
		s.lastSubscription++
		number = s.lastSubscription
	}
	s.subscribers[conn] = subscription{number: number, statistics: statistics, owner: owner}
	return number
}

// WantStatistics changes what subscription [number] of [owner] wants on the
// connection it already has. False is no such subscription.
func (s *Server) WantStatistics(number uint64, owner string, statistics bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn, wants := range s.subscribers {
		if wants.number == number && wants.owner == owner {
			wants.statistics = statistics
			s.subscribers[conn] = wants
			return true
		}
	}
	return false
}

func (s *Server) forget(conn *Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.subscribers, conn)
}

// Broadcast queues a notification for every subscriber without touching a pipe.
func (s *Server) Broadcast(method string, params any) {
	s.push(method, params, func(subscription) bool { return true })
}

// BroadcastTo reaches only the subscribers of [owner]: the pipe is open to every
// signed-in user.
func (s *Server) BroadcastTo(owner string, method string, params any) {
	s.push(method, params, func(wants subscription) bool { return wants.owner == owner })
}

// BroadcastStatistics reaches the subscribers that want statistics.
func (s *Server) BroadcastStatistics(method string, params any) {
	s.push(method, params, func(wants subscription) bool { return wants.statistics })
}

// push encodes a notification once for all its targets.
func (s *Server) push(method string, params any, wanted func(subscription) bool) {
	targets := s.targets(wanted)
	if len(targets) == 0 {
		return
	}
	line, err := notification(&s.numbers, method, params)
	if err != nil {
		return
	}
	for _, conn := range targets {
		conn.send(line)
	}
}

func (s *Server) targets(wanted func(subscription) bool) []*Conn {
	s.mu.RLock()
	defer s.mu.RUnlock()

	targets := make([]*Conn, 0, len(s.subscribers))
	for conn, wants := range s.subscribers {
		if wanted(wants) {
			targets = append(targets, conn)
		}
	}
	return targets
}

// Serve reads one connection until it ends and runs its calls one at a time, in
// order. A malformed line is answered and the connection continues.
func (s *Server) Serve(stream io.ReadWriteCloser) {
	conn := newConn(stream, &s.numbers)
	defer conn.Close()
	defer s.forget(conn)
	go conn.pump()

	lines := make(chan []byte, readAhead)
	go conn.read(lines)
	for line := range lines {
		// Drained, not run: a closed client's calls have nobody to answer to.
		if conn.ended() {
			continue
		}
		s.dispatch(conn, line)
	}
	conn.finishWriting()
}

// read hands lines to Serve and, when the client is gone, ends the context the
// call in hand may be waiting under.
func (c *Conn) read(lines chan<- []byte) {
	defer close(lines)
	defer c.cancel()
	defer logging.Recover("the reader of an RPC connection")

	reader := bufio.NewReaderSize(c.stream, readBufferSize)
	for {
		line, err := readLine(reader)
		if len(line) > 0 && (err == nil || errors.Is(err, io.EOF)) {
			select {
			case lines <- line:
			default:
				// Waiting here would keep the reader from seeing the hang-up.
				logging.Printf("rpc: more than %d calls waited behind the one in hand; closing the client", readAhead)
				c.Close()
				return
			}
		}
		if err == nil {
			continue
		}
		// The answer to a line over the cap is queued after the reader ended.
		if !errors.Is(err, io.EOF) {
			logging.Printf("rpc: the connection ended on %v", err)
		}
		if errors.Is(err, errTooLong) {
			_ = c.write(errorResponse(nil, CodeParse, "the message is too long"))
		}
		return
	}
}

var errTooLong = errors.New("a line longer than the message cap")

// readLine answers one line without its line end, in a slice of its own so the
// reader's buffer stays small after a long line.
func readLine(reader *bufio.Reader) ([]byte, error) {
	chunk, err := reader.ReadSlice('\n')
	line := bytes.Clone(chunk)
	for errors.Is(err, bufio.ErrBufferFull) {
		// The rest of a line already at the cap may never come.
		if len(line) >= maxMessageSize {
			return nil, errTooLong
		}
		chunk, err = reader.ReadSlice('\n')
		line = append(line, chunk...)
	}
	if len(line) > maxMessageSize {
		return nil, errTooLong
	}
	return bytes.TrimRight(line, "\r\n"), err
}

func (s *Server) dispatch(conn *Conn, line []byte) {
	var request Request
	if err := json.Unmarshal(line, &request); err != nil {
		_ = conn.write(errorResponse(nil, CodeParse, "malformed message"))
		return
	}
	if request.Version != "2.0" || request.Method == "" {
		_ = conn.write(errorResponse(request.ID, CodeInvalidRequest, "not a JSON-RPC 2.0 request"))
		return
	}

	method, known := s.methods[request.Method]
	if !known {
		_ = conn.write(errorResponse(request.ID, CodeMethodNotFound, "unknown method"))
		return
	}

	result, err := method(conn, request.Params)
	if request.ID == nil {
		return
	}
	if err != nil {
		_ = conn.write(failureResponse(request.ID, err))
		return
	}
	line, err = json.Marshal(resultFrame{Version: "2.0", ID: request.ID, Result: result})
	if err != nil {
		_ = conn.write(errorResponse(request.ID, CodeInternal, "unencodable result"))
		return
	}
	conn.send(append(line, '\n'))
}

func failureResponse(id json.RawMessage, err error) Response {
	var failure *Failure
	if errors.As(err, &failure) {
		return Response{
			Version: "2.0",
			ID:      id,
			Error: &Error{
				Code:    failure.Code,
				Message: failure.Reason,
				Data:    &ErrorData{Reason: failure.Reason},
			},
		}
	}
	return errorResponse(id, CodeInternal, "internal error")
}

func errorResponse(id json.RawMessage, code int, message string) Response {
	return Response{
		Version: "2.0",
		ID:      id,
		Error:   &Error{Code: code, Message: message},
	}
}
