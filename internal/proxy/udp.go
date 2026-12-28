package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"verqis.local/netkit/namecache"
	"verqis.local/netkit/proxyport"
	"verqis.local/netkit/relay"
	"verqis.local/netkit/socks5"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/flowcond"
)

// maxDatagram fits a reassembled datagram, not just a link MTU.
const maxDatagram = 64 * 1024

// datagramBuffers hold a whole datagram and the header room an answer needs.
// Every association reads into one per socket, so they come out of a pool.
var datagramBuffers = sync.Pool{
	New: func() any {
		buffer := make([]byte, socks5.DatagramHeadroom+maxDatagram)
		return &buffer
	},
}

// associate answers UDP ASSOCIATE for as long as the control connection lives.
// [where] says where the caller will send from, not to.
func (s *Server) associate(ctx context.Context, control net.Conn, where Target) {
	socks5.Associate(control, where, s.Address().Addr(), func(caller *net.UDPConn, sender *socks5.Sender) func() {
		session := newAssociation(ctx, s, caller, sender)
		go session.pump()
		return session.close
	})
}

func newAssociation(lifetime context.Context, server *Server, caller *net.UDPConn, sender *socks5.Sender) *association {
	ctx, cancel := context.WithCancel(lifetime)
	return &association{
		server: server,
		caller: caller,
		sender: sender,
		ctx:    ctx,
		cancel: cancel,
		far:    map[dnsroute.Direction]*farSocket{},
	}
}

// association is one caller sending datagrams through the port.
type association struct {
	server *Server
	caller *net.UDPConn

	// sender is checked before the first datagram claims the association, on a shared port a neighbour could guess it.
	sender *socks5.Sender

	// ctx ends with the association, so a lookup does not outlive the control connection.
	ctx    context.Context
	cancel context.CancelFunc

	mutex sync.Mutex
	far   map[dnsroute.Direction]*farSocket
	names namecache.Cache[route]
	// allowed is where the invitation of a guest lets its datagrams go, empty for the port's owner.
	allowed map[delivered]struct{}
	closed  bool
}

// delivered is an address and the side its datagrams leave by.
type delivered struct {
	address   netip.Addr
	direction dnsroute.Direction
}

const sentMost = 1024

// farSocket is one direction's socket. A full queue of the userspace stack
// blocks a write with no deadline for good, and with it every later datagram.
// The dispatcher sends one datagram at a time, so the deadline needs no lock.
type farSocket struct {
	net.PacketConn
	// machine is the same socket where the operating system owns it, which takes and gives addresses without allocating.
	machine    *net.UDPConn
	writing    relay.Deadline
	recipients recipients
}

func (s *farSocket) write(body []byte, to netip.AddrPort) (int, error) {
	if s.machine != nil {
		return s.machine.WriteToUDPAddrPort(body, to)
	}
	return s.WriteTo(body, net.UDPAddrFromAddrPort(to))
}

// read answers an invalid address for a datagram whose source is not a UDP one.
func (s *farSocket) read(buffer []byte) (count int, from netip.AddrPort, err error) {
	if s.machine != nil {
		count, from, err = s.machine.ReadFromUDPAddrPort(buffer)
	} else {
		var source net.Addr
		count, source, err = s.ReadFrom(buffer)
		if udp, ok := source.(*net.UDPAddr); ok {
			from = udp.AddrPort()
		}
	}
	return count, netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), err
}

func (a *association) pump() {
	owned := datagramBuffers.Get().(*[]byte)
	defer datagramBuffers.Put(owned)
	dispatcher := socks5.NewDispatcher(a.ctx, socks5.ByName, a.known, a.prepare, a.send)
	socks5.ReadDatagrams(a.caller, a.sender, *owned, dispatcher.Forward)
}

// delivery is a destination made ready: its address and its direction's socket.
type delivery struct {
	socket  *farSocket
	address netip.Addr
}

// known answers from the cache of the current policy and the sockets already
// open, so a datagram to a known destination waits on nobody's lookup.
func (a *association) known(where Target) (delivery, socks5.Readiness) {
	policy := a.server.CurrentPolicy()
	var chosen route
	if !where.Named() {
		chosen = route{direction: policy.ForAddress(where.Address), address: where.Address}
	} else {
		cached, found, failed := a.names.Get(where.Name)
		switch {
		case cached.decidedBy != policy.revision:
			return delivery{}, socks5.Unknown
		case failed:
			return delivery{}, socks5.Refused
		case !found:
			return delivery{}, socks5.Unknown
		}
		chosen = cached
	}
	if chosen.direction == dnsroute.DirectionBlock ||
		policy.RefusesFlow(where.Name, chosen.address, flowcond.UDP, where.Port) {
		return delivery{}, socks5.Refused
	}
	a.mutex.Lock()
	socket, open := a.far[chosen.direction]
	_, allowed := a.allowed[delivered{chosen.address, chosen.direction}]
	a.mutex.Unlock()
	if !open || !allowed && proxyport.FromGuest(a.ctx) {
		return delivery{}, socks5.Unknown
	}
	return delivery{socket: socket, address: chosen.address}, socks5.Ready
}

func (a *association) prepare(_ context.Context, where Target) (delivery, error) {
	chosen, err := a.route(where)
	if err != nil {
		return delivery{}, err
	}
	if chosen.direction == dnsroute.DirectionBlock ||
		a.server.CurrentPolicy().RefusesFlow(where.Name, chosen.address, flowcond.UDP, where.Port) {
		return delivery{}, errBlocked
	}
	if !a.allows(delivered{chosen.address, chosen.direction}) {
		return delivery{}, errBlocked
	}
	socket := a.socketFor(chosen.direction)
	if socket == nil {
		return delivery{}, errNoSocket
	}
	return delivery{socket: socket, address: chosen.address}, nil
}

// allows asks the invitation of a guest once per address: a datagram on its way
// to one already allowed must not wait for the question.
func (a *association) allows(to delivered) bool {
	if !proxyport.FromGuest(a.ctx) {
		return true
	}
	if !proxyport.Allows(a.ctx, to.address, to.direction == dnsroute.DirectionTunnel) {
		return false
	}
	a.mutex.Lock()
	defer a.mutex.Unlock()
	if a.allowed == nil || len(a.allowed) >= sentMost {
		a.allowed = map[delivered]struct{}{}
	}
	a.allowed[to] = struct{}{}
	return true
}

var (
	errBlocked  = errors.New("the destination is blocked")
	errNoSocket = errors.New("no socket for the direction")
)

func (a *association) send(chosen delivery, where Target, body []byte) {
	socket := chosen.socket
	destination := netip.AddrPortFrom(chosen.address.Unmap(), where.Port)
	if err := socket.writing.Extend(); err != nil {
		return
	}
	socket.recipients.writing(destination)
	count, err := socket.write(body, destination)
	if err != nil {
		socket.recipients.failed()
		return
	}
	socket.recipients.wrote(destination, time.Now())
	a.server.CountSent(count)
}

// route is where the datagrams of one name go and which address they go to.
type route struct {
	direction dnsroute.Direction
	address   netip.Addr
	// decidedBy is the revision of the policy that chose [direction], so an answer kept holds none of its tables.
	decidedBy uint64
}

// route resolves even where a name rule decided, since a datagram needs an address,
// and caches the answer per name. An answer outlives no policy: a datagram
// carries no connection to keep a side for.
func (a *association) route(where Target) (route, error) {
	policy := a.server.CurrentPolicy()
	if !where.Named() {
		return route{direction: policy.ForAddress(where.Address), address: where.Address}, nil
	}
	if known, found, failed := a.names.Get(where.Name); known.decidedBy == policy.revision {
		if found {
			return known, nil
		} else if failed {
			return route{}, errUnresolved
		}
	}

	ctx, cancel := context.WithTimeout(a.ctx, proxyport.OpenTimeout)
	defer cancel()
	for {
		answer, err := a.resolve(ctx, policy, where)
		latest := a.server.CurrentPolicy()
		if err != nil || latest.revision == policy.revision || ctx.Err() != nil {
			return answer, err
		}
		policy = latest
	}
}

func (a *association) resolve(ctx context.Context, policy Policy, where Target) (route, error) {
	direction, found, unresolved := a.server.direction(ctx, policy, where)
	if unresolved {
		a.names.Failed(where.Name, route{decidedBy: policy.revision})
		return route{}, errUnresolved
	}

	var addresses []netip.Addr
	if len(found) > 0 {
		// The answer is kept for every port of the name, so a rule holding one port is asked per datagram.
		addresses = a.server.addressesFor(ctx, policy, direction, where.Name, found,
			func(address netip.Addr) bool { return policy.ForAddress(address) == direction })
	} else {
		// A name rule decided before anything resolved the name.
		var err error
		addresses, err = a.server.lookup(ctx, a.server.wayFor(direction), where.Name)
		if err != nil {
			a.names.Failed(where.Name, route{decidedBy: policy.revision})
			return route{}, err
		}
	}

	answer := route{direction: direction, address: addresses[0], decidedBy: policy.revision}
	a.names.Answered(where.Name, answer)
	return answer, nil
}

var errUnresolved = errors.New("the name did not resolve a moment ago")

// recipients are where one socket's datagrams went, it answers only from there.
type recipients struct {
	mutex sync.Mutex
	// underway is the datagram being written, as its answer may come before the write returns.
	underway netip.AddrPort
	sent     map[netip.AddrPort]time.Time
}

func (r *recipients) writing(destination netip.AddrPort) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.underway = destination
}

func (r *recipients) failed() {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.underway = netip.AddrPort{}
}

// wrote lets [destination] answer. Past [sentMost] the one written to longest
// ago is forgotten: clearing them all would drop the replies of every live
// flow until each wrote again.
func (r *recipients) wrote(destination netip.AddrPort, now time.Time) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.underway = netip.AddrPort{}
	if r.sent == nil {
		r.sent = map[netip.AddrPort]time.Time{}
	}
	if _, known := r.sent[destination]; !known && len(r.sent) >= sentMost {
		var oldest netip.AddrPort
		var oldestAt time.Time
		for address, at := range r.sent {
			if oldestAt.IsZero() || at.Before(oldestAt) {
				oldest, oldestAt = address, at
			}
		}
		delete(r.sent, oldest)
	}
	r.sent[destination] = now
}

func (r *recipients) asked(source netip.AddrPort) bool {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	_, sent := r.sent[source]
	return sent || source == r.underway
}

// socketFor opens a direction's far socket on first use and keeps it until its
// reader stops.
func (a *association) socketFor(direction dnsroute.Direction) *farSocket {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	if a.closed {
		return nil
	}
	if socket, open := a.far[direction]; open {
		return socket
	}
	way := a.server.wayFor(direction)
	if way == nil {
		return nil
	}
	opened, err := way.ListenPacket(a.ctx)
	if err != nil {
		a.server.Note("the proxy port could not open a datagram socket: " + err.Error())
		return nil
	}
	machine, _ := opened.(*net.UDPConn)
	socket := &farSocket{
		PacketConn: opened,
		machine:    machine,
		writing:    relay.NewDeadline(opened.SetWriteDeadline, proxyport.OpenTimeout),
	}
	a.far[direction] = socket
	go a.answers(direction, socket)
	return socket
}

// answers relays replies from one far socket to the caller with the SOCKS header,
// laid in front of where each reply was read.
func (a *association) answers(direction dnsroute.Direction, socket *farSocket) {
	defer a.forget(direction, socket)
	owned := datagramBuffers.Get().(*[]byte)
	defer datagramBuffers.Put(owned)
	buffer := *owned
	for {
		count, source, err := socket.read(buffer[socks5.DatagramHeadroom:])
		if err != nil {
			return
		}
		client := a.sender.Claimed()
		if !client.IsValid() || !socket.recipients.asked(source) {
			continue
		}
		payload := socks5.PrefixDatagram(buffer, source, count)
		// A reply too large for the caller, or a full buffer, costs that reply alone.
		if _, err = a.caller.WriteToUDPAddrPort(payload, client); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		a.server.CountReceived(count)
	}
}

// forget closes a socket whose reader stopped, so the next datagram opens one
// that has a reader. A socket opened since in its place stays.
func (a *association) forget(direction dnsroute.Direction, socket *farSocket) {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	_ = socket.Close()
	if a.far[direction] == socket {
		delete(a.far, direction)
	}
}

func (a *association) close() {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	if a.closed {
		return
	}
	a.closed = true
	a.cancel()
	for _, socket := range a.far {
		_ = socket.Close()
	}
}
