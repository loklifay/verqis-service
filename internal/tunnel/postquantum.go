package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"verqis-service/internal/addrlist"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/logging"
	"verqis.local/pqpsk"
)

const (
	// How long the exchange waits for the session's first handshake.
	postQuantumHandshakeWait = time.Minute

	// How long a live interface change waits for the UAPI owner, which looks once per poll.
	uapiRequestWait = 5 * pollInterval
)

var errUAPIUnanswered = errors.New("the tunnel did not take the change in time")

// PostQuantumPlan is who the session asks for a post-quantum preshared key and
// the addresses it asks from. The zero plan is a session that does not ask.
type PostQuantumPlan struct {
	Peer   netip.AddrPort
	Source []netip.Addr
}

func (p PostQuantumPlan) Wanted() bool { return p.Peer.IsValid() }

// PostQuantumFrom reads the block the client writes for a container whose
// server runs the peer.
func PostQuantumFrom(raw []byte) PostQuantumPlan {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return PostQuantumPlan{}
	}
	return postQuantumOf(document)
}

func postQuantumOf(document map[string]any) PostQuantumPlan {
	block, ok := document["pqPsk"].(map[string]any)
	if !ok {
		return PostQuantumPlan{}
	}
	address, err := netip.ParseAddr(field(block, "address"))
	port := intField(block, "port")
	if err != nil || port <= 0 || port > 65535 {
		return PostQuantumPlan{}
	}
	data, ok := jsondoc.ProtocolData(document, field(document, "protocol"))
	if !ok {
		return PostQuantumPlan{}
	}
	return PostQuantumPlan{
		Peer:   netip.AddrPortFrom(address.Unmap(), uint16(port)),
		Source: addrlist.Split(field(data, "client_ip")),
	}
}

// installationOf is what the session comes up with, and what it goes back to
// if the exchange does not finish.
func installationOf(config *wgConfig) (pqpsk.Installation, bool) {
	if len(config.Peers) == 0 {
		return pqpsk.Installation{}, false
	}
	return pqpsk.Installation{
		Private: pqpsk.Key(config.Interface.PrivateKey),
		Server:  pqpsk.Key(config.Peers[0].PublicKey),
		PSK:     pqpsk.Key(config.Peers[0].PresharedKey),
	}, true
}

// uapiRequest is a change to the live interface, handed to the goroutine that
// owns the UAPI connection so that it stays the only writer on it. Its claim
// settles once whether the owner took it or the asker gave up on it.
type uapiRequest struct {
	generation int
	turn       uint64
	lines      string
	done       chan error
	claim      atomic.Int32
}

const (
	requestQueued int32 = iota
	requestTaken
	requestWithdrawn
)

// serveUAPIRequest applies one waiting change, if there is one.
func (c *Controller) serveUAPIRequest(generation int, uapi *uapiConnection) {
	select {
	case request := <-c.uapiRequests:
		if !request.claim.CompareAndSwap(requestQueued, requestTaken) {
			return
		}
		if request.generation != generation || request.turn != c.uapiTurn.Load() {
			request.done <- errUAPIUnanswered
			return
		}
		request.done <- uapi.set(request.lines)
	default:
	}
}

// liveEngine is the running tunnel as the exchange sees it.
type liveEngine struct {
	controller *Controller
	generation int
	turn       uint64
	wait       time.Duration
	// landed: a change reached the interface, so the next one puts it back and is never given up.
	landed *atomic.Bool
}

func (c *Controller) liveEngine(generation int) liveEngine {
	return liveEngine{
		controller: c,
		generation: generation,
		turn:       c.uapiTurn.Load(),
		wait:       uapiRequestWait,
		landed:     &atomic.Bool{},
	}
}

// Set answers [errUAPIUnanswered] only for a change that has not landed and,
// unless it puts back an earlier one, never will.
func (e liveEngine) Set(lines string) error {
	request := &uapiRequest{generation: e.generation, turn: e.turn, lines: lines, done: make(chan error, 1)}
	select {
	case e.controller.uapiRequests <- request:
	case <-time.After(e.wait):
		return errUAPIUnanswered
	}
	select {
	case err := <-request.done:
		e.landed.Store(true)
		return err
	case <-time.After(e.wait):
	}
	if e.landed.Load() || request.claim.CompareAndSwap(requestQueued, requestWithdrawn) {
		return errUAPIUnanswered
	}
	// Taken as the wait ran out, so the write ends within the connection's deadline.
	e.landed.Store(true)
	return <-request.done
}

// startPostQuantum runs the exchange once the session has shaken hands. A
// failure leaves the session on its installation keys and says so, it never ends
// the session.
func (c *Controller) startPostQuantum(ctx context.Context, generation int, exchange postQuantumExchange, waitForAddress func(netip.Addr) error) {
	if !c.notePostQuantum(ctx, generation, pqpsk.StateNegotiating) {
		return
	}
	state, err := c.exchangePostQuantum(ctx, generation, exchange, waitForAddress)
	if !c.notePostQuantum(ctx, generation, state) {
		return
	}
	if err != nil {
		logging.Printf("the post-quantum exchange did not happen; the installation keys stay: %v", err)
		return
	}
	logging.Printf("the session is on a post-quantum preshared key")
}

// notePostQuantum says [state] for the exchange [ctx] belongs to, unless it was
// called off: a stop and a start say theirs under the same mutex.
func (c *Controller) notePostQuantum(ctx context.Context, generation int, state pqpsk.State) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if ctx.Err() != nil || c.generation != generation {
		return false
	}
	c.postQuantum.Store(int32(state))
	return true
}

// postQuantumExchange is one exchange: with whom, from which keys, through which
// turn of the interface, and the handshake it builds on, the first after since.
type postQuantumExchange struct {
	plan         PostQuantumPlan
	installation pqpsk.Installation
	engine       liveEngine
	since        time.Time
}

func (c *Controller) exchangePostQuantum(ctx context.Context, generation int, exchange postQuantumExchange, waitForAddress func(netip.Addr) error) (pqpsk.State, error) {
	plan := exchange.plan
	source, found := sourceFor(plan)
	if !found {
		return pqpsk.StateFallback, errors.New("the session has no address to ask from")
	}
	if err := waitForAddress(source); err != nil {
		return pqpsk.StateFallback, err
	}
	if err := c.waitForHandshake(ctx, generation, exchange.since); err != nil {
		return pqpsk.StateFallback, err
	}
	dialer := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(source, 0))}
	dial := func(ctx context.Context) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", plan.Peer.String())
	}
	return pqpsk.Negotiate(ctx, dial, exchange.engine, exchange.installation)
}

// sourceFor is the address of the session in the family of the peer.
func sourceFor(plan PostQuantumPlan) (netip.Addr, bool) {
	for _, source := range plan.Source {
		if source.Is4() == plan.Peer.Addr().Is4() {
			return source, true
		}
	}
	return netip.Addr{}, false
}

func (c *Controller) waitForHandshake(ctx context.Context, generation int, since time.Time) error {
	deadline := time.Now().Add(postQuantumHandshakeWait)
	for {
		c.mutex.Lock()
		shaken := c.handshakes.Last.After(since) && c.generation == generation
		c.mutex.Unlock()
		if shaken {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("no handshake to build on")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// returnToInstallation puts a session that stopped hearing back on the keys its
// server always knows, and exchanges again on the next handshake. A server whose
// container restarted has forgotten the ephemeral ones.
func (c *Controller) returnToInstallation(uapi *uapiConnection) {
	if pqpsk.State(c.postQuantum.Load()) != pqpsk.StateActive {
		return
	}
	c.mutex.Lock()
	generation, installation := c.generation, c.installation
	c.mutex.Unlock()
	c.stopPostQuantum()
	returned := time.Now()
	if err := uapi.set(pqpsk.SwitchLines(installation.Private, installation.Server, installation.PSK)); err != nil {
		logging.Printf("the session stays on keys its server may have forgotten: %v", err)
		return
	}
	logging.Printf("the session went back to its installation keys and exchanges them again")
	go c.renegotiate(generation, returned)
}

// stopPostQuantum calls off an exchange in flight, and answers whether the
// session had one to call off. The keys go with the session.
func (c *Controller) stopPostQuantum() bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	cancel := c.postQuantumCancel
	c.postQuantumCancel = nil
	c.uapiTurn.Add(1)
	if cancel != nil {
		cancel()
	}
	c.postQuantum.Store(int32(pqpsk.StateOff))
	return cancel != nil
}
