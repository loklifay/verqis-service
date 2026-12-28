package dnsroute

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/dns/dnsmessage"
	"verqis.local/netkit/dnsrecord"
	"verqis.local/netkit/dnswire"
	"verqis.local/netkit/exchange"
	"verqis.local/netkit/failover"
	"verqis.local/netkit/localnet"
	"verqis.local/netkit/onlyipv4"

	"verqis-service/internal/logging"
)

const (
	// upstreamTimeout keeps a dead upstream from holding a goroutine.
	upstreamTimeout = 4 * time.Second

	sweepInterval = time.Minute

	// questionBudget bounds a question across every address it is tried at, past one address's own timeout.
	questionBudget = 10 * time.Second

	// mostQuestions in flight at once, each holding a socket until its budget runs out.
	mostQuestions = 256
)

// DialControl pins a socket to one interface, in the shape of net.Dialer.Control.
type DialControl = func(network, address string, connection syscall.RawConn) error

// Upstream is where the resolver forwards to, chosen in order: a rule naming a
// resolver, the network's resolver for a bypassed name, the config's servers.
type Upstream struct {
	// The servers of the config, on the far side of the tunnel.
	Servers []string

	// Transport applies to the config's servers alone, the network's resolver and the rule-named ones are asked in the open.
	Transport Transport

	// Roots is what the encrypted transports verify against, nil means the machine store.
	Roots *x509.CertPool

	// Records are the names answered here with nobody asked, ahead of everything below.
	Records dnsrecord.Records

	// Rules name which resolver answers for which name.
	Rules ResolverRules

	// InTheOpen are asked in a plain datagram at [Upstream.Servers] ahead of any rule.
	InTheOpen dnswire.InTheOpen

	// Local asks a bypassed name at its interface's resolver, across the tunnel it would resolve to the node nearest the server.
	Local bool

	// Zones are asked at the network's resolver whatever their direction, never across the tunnel.
	Zones *localnet.Zones

	// OnlyIPv4 is a tunnel that carries no IPv6. A name a rule sends into it is then answered
	// with no IPv6 address, which would lead past the tunnel or nowhere.
	OnlyIPv4 bool

	// Through is given to every socket asking the config's servers, nil leaves them as they are.
	Through DialControl
}

// Server is the resolver the tunnel adapter points at. It forwards queries and
// answers unchanged, choosing the upstream per name and noting the resolved
// addresses.
type Server struct {
	observer *Observer
	upstream Upstream

	// servers are the config's resolvers, reached through the tunnel by the routing table.
	servers []upstreamAddress
	client  *dns.Client

	// encrypted carries the questions to them unless the transport is plain.
	encrypted exchanger

	order failover.Order[upstreamAddress]

	// stagger is failover.Stagger at zero.
	stagger time.Duration

	// local and pinned are the physical interface's resolvers and a client bound to it, both change with the network.
	mutex  sync.Mutex
	local  []upstreamAddress
	pinned *dns.Client
	// zonesRevision counts the changes of the zones, so a zone's answer taken meanwhile is dropped.
	zonesRevision uint64

	// network is held for reading while an answer lays its routes, and for writing while the network moves.
	network sync.RWMutex

	// The listeners and their sockets, bound before serving starts. Shutdown ignores a server not yet serving.
	udp    *dns.Server
	tcp    *dns.Server
	packet net.PacketConn
	stream net.Listener

	// queries counts canary refusals too. refused and failures count names every resolver declined.
	queries    atomic.Int64
	unanswered atomic.Int64
	refused    atomic.Int64
	failures   atomic.Int64
	unwrapped  atomic.Int64

	// spare counts answers from an address other than the first of its set.
	spare atomic.Int64

	// budget and mostActive are off at zero, Listen sets both.
	budget     time.Duration
	mostActive int64
	active     atomic.Int64
	turnedAway atomic.Int64

	stopOnce sync.Once
	stopped  chan struct{}

	askOnce    sync.Once
	asking     context.Context
	stopAsking context.CancelFunc
}

// upstreamAddress is one place to ask, whether it is asked past the tunnel and is encrypted.
type upstreamAddress struct {
	address string
	// local: the answer holds only on the network it was asked on, and the socket is pinned to the physical interface.
	local bool
	// loopback: a resolver on this machine, which no interface leads to.
	loopback  bool
	encrypted bool
}

// Listen serves on port 53 of the tunnel adapter's own address. [onLate] hears a listener
// that fails after Listen returned, and which server it ended.
func Listen(
	address netip.Addr,
	upstream Upstream,
	observer *Observer,
	onLate func(*Server, error),
) (*Server, error) {
	if len(upstream.Servers) == 0 {
		return nil, errors.New("dnsroute: no upstream resolver")
	}

	// Before the listeners: a transport nobody can speak refuses the session.
	servers, err := endpointsFor(upstream.Servers, upstream.Transport)
	if err != nil {
		return nil, err
	}
	encrypted, err := newExchanger(
		upstream.Transport, upstream.Roots, encryptedUpstreamTimeout, upstream.Through)
	if err != nil {
		return nil, err
	}

	server := &Server{
		observer:   observer,
		upstream:   upstream,
		servers:    servers,
		client:     plainClient(upstream.Through),
		encrypted:  encrypted,
		budget:     questionBudget,
		mostActive: mostQuestions,
		stopped:    make(chan struct{}),
	}

	listen := net.JoinHostPort(address.String(), "53")
	handler := dns.HandlerFunc(server.handle)

	// Bound here, so a taken address fails now.
	packet, err := net.ListenPacket("udp", listen)
	if err != nil {
		server.Close()
		return nil, fmt.Errorf("dnsroute: listen on %s: %w", listen, err)
	}
	stream, err := net.Listen("tcp", listen)
	if err != nil {
		_ = packet.Close()
		server.Close()
		return nil, fmt.Errorf("dnsroute: listen on %s: %w", listen, err)
	}

	server.packet = packet
	server.stream = stream
	server.udp = &dns.Server{PacketConn: packet, Handler: handler}
	server.tcp = &dns.Server{Listener: stream, Handler: handler}

	started := make(chan error, 2)
	go serveInto("the UDP resolver", server.udp.ActivateAndServe, started)
	go serveInto("the TCP resolver", server.tcp.ActivateAndServe, started)

	go func() {
		defer logging.Recover("watching the resolver")
		server.watch(listen, started, onLate)
	}()
	go func() {
		defer logging.Recover("the resolver sweep")
		server.sweep()
	}()
	return server, nil
}

// plainClient asks the config's servers in the open.
func plainClient(through DialControl) *dns.Client {
	if through == nil {
		return &dns.Client{Timeout: upstreamTimeout}
	}
	// With a Dialer set, the client's timeout does not cover connecting.
	return &dns.Client{
		Timeout: upstreamTimeout,
		Dialer:  &net.Dialer{Timeout: upstreamTimeout, Control: through},
	}
}

// serveInto hands [started] how a listener ended, a panic included.
func serveInto(where string, serve func() error, started chan<- error) {
	defer logging.RecoverInto(where, func(err error) { started <- err })
	started <- serve()
}

// watch reports a listener that stopped serving. A shutdown ends both without an error.
func (s *Server) watch(listen string, started <-chan error, onLate func(*Server, error)) {
	select {
	case <-s.stopped:
	case err := <-started:
		if err == nil || s.closing() {
			return
		}
		logging.Printf("dnsroute: the resolver on %s stopped: %v", listen, err)
		s.Close()
		if onLate != nil {
			onLate(s, err)
		}
	}
}

func (s *Server) closing() bool {
	select {
	case <-s.stopped:
		return true
	default:
		return false
	}
}

// questions is what every upstream question runs under, until [Server.Close].
func (s *Server) questions() context.Context {
	s.askOnce.Do(func() {
		s.asking, s.stopAsking = context.WithCancel(context.Background())
	})
	return s.asking
}

// Close cancels the questions in flight before Shutdown, which waits for every
// handler.
func (s *Server) Close() {
	s.stopOnce.Do(func() {
		if unanswered := s.unanswered.Load(); unanswered > 0 {
			logging.Printf("dns: %d of %d queries went unanswered over %s",
				unanswered, s.queries.Load(), s.upstream.Transport.orPlain())
		}
		if refused := s.refused.Load() + s.failures.Load(); refused > 0 {
			logging.Printf("dns: %d of %d queries were failed or refused by every resolver over %s",
				refused, s.queries.Load(), s.upstream.Transport.orPlain())
		}
		if turnedAway := s.turnedAway.Load(); turnedAway > 0 {
			logging.Printf("dns: %d queries were turned away past %d in flight",
				turnedAway, s.mostActive)
		}
		if held := s.observer.Held(); held.MostRoutes > 0 || held.Refusals > 0 {
			logging.Printf("dns: answers held at most %d routes and %d refusals, %d of them on a shared address now, the slowest change took %s",
				held.MostRoutes, held.Refusals, held.Shared, held.Slowest.Round(time.Millisecond))
		}
		close(s.stopped)
		s.questions()
		s.stopAsking()
		if s.udp != nil {
			_ = s.udp.Shutdown()
		}
		if s.tcp != nil {
			_ = s.tcp.Shutdown()
		}
		// Shutdown skips a server not yet serving, so the sockets are closed here too.
		if s.packet != nil {
			_ = s.packet.Close()
		}
		if s.stream != nil {
			_ = s.stream.Close()
		}
		if s.encrypted != nil {
			s.encrypted.close()
		}
		s.observer.Clear()
	})
}

// ResetUpstream drops the connections to the config's servers, made from an address the machine no longer has.
func (s *Server) ResetUpstream() {
	if s.encrypted != nil {
		s.encrypted.reset()
	}
}

// handle runs on a library goroutine that has no recover of its own.
func (s *Server) handle(writer dns.ResponseWriter, request *dns.Msg) {
	defer logging.Recover("answering a name")

	s.queries.Add(1)

	if isCanary(request) {
		refusal := new(dns.Msg)
		refusal.SetRcode(request, dns.RcodeNameError)
		_ = writer.WriteMsg(refusal)
		return
	}

	if s.mostActive > 0 {
		defer s.active.Add(-1)
		if s.active.Add(1) > s.mostActive {
			if s.turnedAway.Add(1) == 1 {
				logging.Printf("dns: more than %d queries in flight, turning the rest away", s.mostActive)
			}
			failure := new(dns.Msg)
			failure.SetRcode(request, dns.RcodeServerFailure)
			_ = writer.WriteMsg(failure)
			return
		}
	}

	keptInside := s.upstream.OnlyIPv4 && s.observer.RuledInto(nameAsked(request))
	if keptInside {
		if answer := rewritten(request, onlyipv4.Answer); answer != nil {
			_ = writer.WriteMsg(answer)
			return
		}
	}

	ctx := s.questions()
	if s.budget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.budget)
		defer cancel()
	}
	stream := overStream(writer)
	asked := func() (*dns.Msg, error) {
		response, on, err := s.forward(ctx, request, stream)
		if err != nil {
			return nil, err
		}
		if keptInside && request.Question[0].Qtype != dns.TypeA {
			if stripped := rewritten(response, onlyipv4.Strip); stripped != nil {
				response = stripped
			}
		}
		return response, s.settleOn(ctx, on, request, response)
	}
	response, err := asked()
	if errors.Is(err, errNetworkMoved) {
		response, err = asked()
	}
	if err != nil {
		// Logged once per session and without the name, then only counted.
		if s.unanswered.Add(1) == 1 {
			logging.Printf("dns: no answer over %s: %v",
				s.upstream.Transport.orPlain(), err)
		}
		failure := new(dns.Msg)
		failure.SetRcode(request, dns.RcodeServerFailure)
		_ = writer.WriteMsg(failure)
		return
	}
	s.countDeclined(response)
	if !overStream(writer) {
		response.Truncate(datagramSize(request))
	}
	_ = writer.WriteMsg(response)
}

// countDeclined counts a name every resolver failed or refused, by the code passed on.
func (s *Server) countDeclined(response *dns.Msg) {
	if !unansweredBy(response) {
		return
	}
	counter := &s.failures
	if response.Rcode == dns.RcodeRefused {
		counter = &s.refused
	}
	if counter.Add(1) == 1 {
		logging.Printf("dns: every resolver over %s answered %s",
			s.upstream.Transport.orPlain(), dns.RcodeToString[response.Rcode])
	}
}

// rewritten gives [message] to a rewrite shared with the Android router in wire form, nil where it has no answer.
func rewritten(message *dns.Msg, rewrite func([]byte) []byte) *dns.Msg {
	packed, err := message.Pack()
	if err != nil {
		return nil
	}
	changed := rewrite(packed)
	if changed == nil {
		return nil
	}
	answer := new(dns.Msg)
	if answer.Unpack(changed) != nil {
		return nil
	}
	return answer
}

// datagramSize is what the asker takes over UDP. An encrypted transport answers in full,
// and a reply past that size without the TC bit is never asked again over TCP.
func datagramSize(request *dns.Msg) int {
	if option := request.IsEdns0(); option != nil {
		return int(option.UDPSize())
	}
	return dns.MinMsgSize
}

// exposesECH answers whether a question can be answered with an ECH configuration this
// server may rewrite. A stub asking with DO and CD validates the signatures itself and
// would throw a rewritten answer away whole.
func exposesECH(request *dns.Msg) bool {
	if request == nil || len(request.Question) == 0 || request.Question[0].Qtype != dns.TypeHTTPS {
		return false
	}
	options := request.IsEdns0()
	return !(request.CheckingDisabled && options != nil && options.Do())
}

// Activity is the names answered and what those answers hold.
type Activity struct {
	Queries int64
	Spare   int64

	// Failed is the names no resolver answered, the stub was told SERVFAIL.
	Failed   int64
	Held     Held
	Unrouted Missing
}

func (s *Server) Activity() Activity {
	return Activity{
		Queries:  s.queries.Load(),
		Spare:    s.spare.Load(),
		Failed:   s.unanswered.Load(),
		Held:     s.observer.Held(),
		Unrouted: s.observer.Missing(),
	}
}

// Counts are the names asked and how the unresolved ended, cheap enough for every sample.
type Counts struct {
	Asked int64

	// Silent had no answer, ServerFailures and Refusals had SERVFAIL or REFUSED for the last one.
	Silent         int64
	ServerFailures int64
	Refusals       int64
}

func (s *Server) Counts() Counts {
	return Counts{
		Asked:          s.queries.Load(),
		Silent:         s.unanswered.Load(),
		ServerFailures: s.failures.Load(),
		Refusals:       s.refused.Load(),
	}
}

func isCanary(request *dns.Msg) bool {
	return request != nil && len(request.Question) > 0 && dnswire.IsCanary(request.Question[0].Name)
}

// SetLocal points the resolver at the physical interface's resolvers, reached through [pin].
// Called again whenever the network changes. Either the list or the pin may be empty.
func (s *Server) SetLocal(pin DialControl, resolvers []netip.Addr) {
	local := make([]upstreamAddress, 0, len(resolvers))
	for _, resolver := range resolvers {
		local = append(local, reachedBy(resolver))
	}

	var pinned *dns.Client
	if pin != nil {
		pinned = &dns.Client{
			Timeout: upstreamTimeout,
			// With a Dialer set, the client's timeout does not cover connecting.
			Dialer: &net.Dialer{Timeout: upstreamTimeout, Control: pin},
		}
	}

	s.mutex.Lock()
	s.local = local
	s.pinned = pinned
	// Under the same lock as the list and the pin, so a query holding the old ones records on the old network.
	s.order.Reset()
	s.mutex.Unlock()
}

// SetZones replaces the reverse zones asked at the network's resolver.
func (s *Server) SetZones(zones *localnet.Zones) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.upstream.Zones = zones
	s.zonesRevision++
}

func (s *Server) zones() *localnet.Zones {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.upstream.Zones
}

// MoveTo takes back the session's host routes and points the resolver at the new network in
// one step. An answer the old network's resolvers give after it lays no route and is asked again.
func (s *Server) MoveTo(pin DialControl, resolvers []netip.Addr) {
	s.network.Lock()
	defer s.network.Unlock()
	s.observer.Clear()
	s.SetLocal(pin, resolvers)
}

// answeredOn is where an answer came from: one of a network's own resolvers
// holds only on the network it was asked on.
type answeredOn struct {
	local      bool
	generation failover.Generation
	zones      uint64
}

// settleOn lays the routes of [response] within the question's [ctx], then judges its ECH
// by them and caps its lifetimes to them, all before a move can take the routes back.
// It answers [errNetworkMoved] where a resolver of a network the server has since left gave it.
func (s *Server) settleOn(ctx context.Context, on answeredOn, request, response *dns.Msg) error {
	s.network.RLock()
	defer s.network.RUnlock()
	if on.local && (on.generation != s.order.Generation() || on.zones != s.zonesSeen()) {
		return errNetworkMoved
	}
	if err := s.observer.routeAnswers(ctx, answersOf(response)); err != nil {
		return err
	}
	if exposesECH(request) {
		name := nameAsked(request)
		exposed := func(hints []netip.Addr) bool { return s.observer.Exposed(name, hints) }
		if withoutBlockedECH(response, exposed) && s.unwrapped.Add(1) == 1 {
			logging.Printf("dns: an ECH configuration the network blocks was taken out of an answer")
		}
	}
	s.observer.ClampTTLs(response)
	return nil
}

// errNetworkMoved is an answer from the resolvers of a network the server has since left,
// or about zones it has since changed. The question is asked once more.
var errNetworkMoved = errors.New("dnsroute: the network moved while the name was asked")

func (s *Server) zonesSeen() uint64 {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.zonesRevision
}

func (s *Server) localPath() ([]upstreamAddress, *dns.Client, failover.Generation) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.local, s.pinned, s.order.Generation()
}

// forward asks the one upstream chosen for the name, trying its addresses in order with the
// recently failed ones last. It never falls back to another, a rule-named resolver must not be bypassed.
func (s *Server) forward(ctx context.Context, request *dns.Msg, stream bool) (*dns.Msg, answeredOn, error) {
	if own := s.ownAnswer(request); own != nil {
		return own, answeredOn{}, nil
	}
	local, pinned, generation := s.localPath()
	zones := s.zonesSeen()
	stagger := s.stagger
	if stagger == 0 {
		stagger = failover.Stagger
	}
	name := nameAsked(request)
	chosen := s.upstreamFor(name, local)
	if len(chosen) == 0 {
		if _, ruled := s.upstream.Rules.Match(name); ruled {
			return nil, answeredOn{}, errNoNetworkResolver
		}
		// A local name on a network with no resolver of its own, nobody else holds the zone (RFC 6303).
		missing := new(dns.Msg)
		missing.SetRcode(request, dns.RcodeNameError)
		return missing, answeredOn{local: true, generation: generation, zones: zones}, nil
	}
	open := s.upstream.InTheOpen.Has(name)
	widen := stream && open
	stream = stream && !open
	var unanswered atomic.Pointer[unansweredOn]
	response, from, err := failover.AskOn(ctx, &s.order, generation, chosen, stagger,
		func(ctx context.Context, upstream upstreamAddress) (response *dns.Msg, err error) {
			defer logging.RecoverInto("asking a resolver", func(panicked error) { err = panicked })
			response, err = s.ask(ctx, request, upstream, pinned, stream)
			if err == nil && widen && response.Truncated {
				response = s.askWider(ctx, request, upstream, pinned, response)
			}
			if err == nil && !answers(request, response) {
				return nil, errNotTheAnswer
			}
			if err == nil && unansweredBy(response) {
				unanswered.Store(&unansweredOn{response: response, local: upstream.local})
				return nil, errUnanswered
			}
			return response, err
		})
	if err != nil {
		if kept := unanswered.Load(); kept != nil {
			return kept.response, answeredOn{local: kept.local, generation: generation, zones: zones}, nil
		}
		return nil, answeredOn{}, err
	}
	if from != chosen[0] {
		s.spare.Add(1)
	}
	return response, answeredOn{local: from.local, generation: generation, zones: zones}, nil
}

// ownAnswer is the answer of the profile's record, nil where none is about the question.
func (s *Server) ownAnswer(request *dns.Msg) *dns.Msg {
	if len(request.Question) == 0 || !s.records(request.Question[0].Name, request.Question[0].Qtype) {
		return nil
	}
	query, err := request.Pack()
	if err != nil {
		return nil
	}
	answer := s.upstream.Records.Answer(query)
	own := new(dns.Msg)
	if answer == nil || own.Unpack(answer) != nil {
		return nil
	}
	return own
}

// records answers whether a question falls under a record. A refused name keeps its real
// address, as the refusal closes the address the name is answered with.
func (s *Server) records(name string, kind uint16) bool {
	recorded, found := s.upstream.Records.Named(name, dnsmessage.Type(kind))
	return found && s.observer.Direction(recorded) != DirectionBlock
}

// unansweredOn is a failed or refused answer kept with where it came from.
type unansweredOn struct {
	response *dns.Msg
	local    bool
}

// errUnanswered is a resolver that failed or refused the name, another address may still answer.
var errUnanswered = errors.New("dnsroute: the resolver failed or refused the name")

// errNotTheAnswer is a reply to another question than the one asked.
var errNotTheAnswer = errors.New("dnsroute: the reply answers another question")

// answers tells the reply to [request] from anything else, as dnswire.Answers
// does on the client's side: the library checks the identifier alone.
func answers(request, response *dns.Msg) bool {
	if !response.Response || response.Opcode != request.Opcode || len(response.Question) != len(request.Question) {
		return false
	}
	for index, asked := range request.Question {
		echoed := response.Question[index]
		if echoed.Qtype != asked.Qtype || echoed.Qclass != asked.Qclass || !strings.EqualFold(echoed.Name, asked.Name) {
			return false
		}
	}
	return true
}

// errNoNetworkResolver is a name a rule sends to the network's resolver on a network that has none.
var errNoNetworkResolver = errors.New("dnsroute: the network has no resolver for a name a rule sends to it")

// unansweredBy answers whether [response] is SERVFAIL or REFUSED. NXDOMAIN and an empty answer are answers.
func unansweredBy(response *dns.Msg) bool {
	return response.Rcode == dns.RcodeServerFailure || response.Rcode == dns.RcodeRefused
}

// ask puts one question to one place. An encrypted address is never asked in the open.
func (s *Server) ask(
	ctx context.Context, request *dns.Msg, upstream upstreamAddress, pinned *dns.Client, stream bool,
) (*dns.Msg, error) {
	if upstream.encrypted {
		if s.encrypted == nil {
			return nil, errors.New("dnsroute: nothing to carry an encrypted query")
		}
		return exchangePadded(ctx, s.encrypted, request, upstream.address)
	}

	client := s.client
	if upstream.local && !upstream.loopback && pinned != nil {
		client = pinned
	}
	// A truncated answer makes the stub retry over TCP, so the upstream is asked over TCP too.
	if stream {
		over := *client
		over.Net = "tcp"
		client = &over
	}
	connection, err := client.DialContext(ctx, upstream.address)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	question := request.Copy()
	if !stream {
		packet, err := question.Pack()
		if err != nil {
			return nil, err
		}
		resending, stop := context.WithCancel(ctx)
		defer stop()
		// A lost datagram would cost the stub its own timeout and fail the address for the next questions.
		go exchange.Resending(resending, connection, packet)
	}
	return exchangeOver(ctx, client, question, connection)
}

// widerDatagram is the room a question asked in the open over UDP offers when the stub
// asked over a stream: what a datagram through the tunnel carries without fragments.
const widerDatagram = 1232

// askWider asks again with [widerDatagram] what a stub asked over a stream and the open
// datagram answered [truncated]. An OPT record the stub did not send is taken back out (RFC 6891 §7).
func (s *Server) askWider(
	ctx context.Context, request *dns.Msg, upstream upstreamAddress, pinned *dns.Client, truncated *dns.Msg,
) *dns.Msg {
	if datagramSize(request) >= widerDatagram {
		return truncated
	}
	wider := request.Copy()
	option := wider.IsEdns0()
	if option == nil {
		wider.SetEdns0(widerDatagram, false)
	} else {
		option.SetUDPSize(widerDatagram)
	}
	response, err := s.ask(ctx, wider, upstream, pinned, false)
	if err != nil {
		return truncated
	}
	if option == nil {
		response.Extra = slices.DeleteFunc(response.Extra, func(record dns.RR) bool {
			return record.Header().Rrtype == dns.TypeOPT
		})
	}
	return response
}

// exchangeOver closes [connection] when [ctx] ends, as the library honours a deadline, not cancellation.
func exchangeOver(ctx context.Context, client *dns.Client, request *dns.Msg, connection *dns.Conn) (*dns.Msg, error) {
	return exchange.Over(ctx, connection, func(connection *dns.Conn) (*dns.Msg, error) {
		response, _, err := client.ExchangeWithConnContext(ctx, request, connection)
		return response, err
	})
}

func overStream(writer dns.ResponseWriter) bool {
	address := writer.RemoteAddr()
	return address != nil && strings.HasPrefix(address.Network(), "tcp")
}

// upstreamFor answers where [name] is asked. A bypassed name on a network without a resolver
// falls to the config's servers, the one place this does not fail closed. A local zone there gets nowhere.
func (s *Server) upstreamFor(name string, local []upstreamAddress) []upstreamAddress {
	_, _, chosen := s.choose(name, local)
	return chosen
}

// ResolverChoice is which of the three places a name is asked at, or the record that answers it.
type ResolverChoice string

const (
	ResolverNamed   ResolverChoice = "named"
	ResolverNetwork ResolverChoice = "network"
	ResolverTunnel  ResolverChoice = "tunnel"
	ResolverRecord  ResolverChoice = "record"
)

// HoldingOf is what an answer through this resolver laid for [address].
func (s *Server) HoldingOf(address netip.Addr) (Holding, bool) {
	return s.observer.HoldingOf(address)
}

// ResolverOf answers where [name] would be asked, with the address when one resolver was named or offered.
func (s *Server) ResolverOf(name string) (ResolverChoice, netip.Addr) {
	if s.records(name, dns.TypeA) {
		return ResolverRecord, netip.Addr{}
	}
	local, _, _ := s.localPath()
	choice, address, _ := s.choose(name, local)
	return choice, address
}

func (s *Server) choose(
	name string, local []upstreamAddress,
) (ResolverChoice, netip.Addr, []upstreamAddress) {
	// Ahead of any rule: no other resolver knows the zone.
	if s.upstream.InTheOpen.Has(name) {
		return ResolverTunnel, netip.Addr{}, routedNormally(withPort(s.upstream.Servers))
	}

	if resolver, matched := s.upstream.Rules.Match(name); matched {
		if !resolver.IsValid() {
			return networkChoice(local)
		}
		chosen := reachedBy(resolver)
		// The rule says where, the name's direction says which way: a far-side resolver is reached through the tunnel.
		chosen.local = s.bypasses(name)
		return ResolverNamed, resolver, []upstreamAddress{chosen}
	}
	if zones := s.zones(); zones.Owns(name) {
		return networkChoice(answerersOf(zones, local))
	}
	if s.upstream.Local && len(local) > 0 && s.bypasses(name) {
		return networkChoice(local)
	}
	return ResolverTunnel, netip.Addr{}, s.servers
}

func networkChoice(resolvers []upstreamAddress) (ResolverChoice, netip.Addr, []upstreamAddress) {
	if len(resolvers) == 0 {
		return ResolverNetwork, netip.Addr{}, nil
	}
	first, _ := netip.ParseAddrPort(resolvers[0].address)
	return ResolverNetwork, first.Addr(), resolvers
}

func (s *Server) bypasses(name string) bool {
	return s.observer.Direction(name) == DirectionBypass
}

// reachedBy is a resolver asked past the tunnel.
func reachedBy(resolver netip.Addr) upstreamAddress {
	return upstreamAddress{
		address:  net.JoinHostPort(resolver.String(), "53"),
		local:    true,
		loopback: resolver.IsLoopback(),
	}
}

// routedNormally leaves addresses to the routing table.
func routedNormally(addresses []string) []upstreamAddress {
	chosen := make([]upstreamAddress, 0, len(addresses))
	for _, address := range addresses {
		chosen = append(chosen, upstreamAddress{address: address})
	}
	return chosen
}

// nameAsked is the name a message asks the rules about, as [dnswire.Site] reads it, or ""
// for none, which takes the default direction.
func nameAsked(request *dns.Msg) string {
	if request == nil || len(request.Question) == 0 {
		return ""
	}
	question := request.Question[0]
	return canonical(dnswire.Site(question.Name, dnsmessage.Type(question.Qtype)))
}

func (s *Server) sweep() {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopped:
			return
		case <-ticker.C:
			if removed := s.observer.Expire(); len(removed) > 0 {
				logging.Printf("dns: %d expired routes removed", len(removed))
			}
		}
	}
}

// answersOf follows the CNAME chain by name, so the addresses count for the name asked.
// An HTTPS record's hints count too, and the additional addresses its target leads to
// (RFC 9460 §5.2, §7.3). An additional address no chain leads to is not routed.
func answersOf(response *dns.Msg) []Answer {
	if response == nil || len(response.Question) == 0 {
		return nil
	}
	asked, site := canonical(response.Question[0].Name), nameAsked(response)

	aliases := map[string]string{}
	for _, record := range response.Answer {
		owner := canonical(record.Header().Name)
		switch typed := record.(type) {
		case *dns.CNAME:
			aliases[canonical(typed.Target)] = owner
		case *dns.HTTPS:
			// An empty target is the owner itself.
			if target := canonical(typed.Target); target != "" && target != owner {
				aliases[target] = owner
			}
		}
	}

	answers := make([]Answer, 0, len(response.Answer))
	add := func(owner string, address netip.Addr, ttl uint32) {
		name := origin(owner, aliases, asked)
		if name == asked {
			name = site
		}
		answers = append(answers, Answer{
			Name:    name,
			Address: address,
			TTL:     time.Duration(ttl) * time.Second,
		})
	}
	for _, record := range response.Answer {
		owner, ttl := canonical(record.Header().Name), record.Header().Ttl
		if https, ok := record.(*dns.HTTPS); ok {
			for _, hint := range hintsOf(https) {
				add(owner, hint, ttl)
			}
		} else if address, ok := addressOf(record); ok {
			add(owner, address, ttl)
		}
	}
	for _, record := range response.Extra {
		owner := canonical(record.Header().Name)
		if address, ok := addressOf(record); ok && origin(owner, aliases, asked) == asked {
			add(owner, address, record.Header().Ttl)
		}
	}
	return answers
}

func addressOf(record dns.RR) (netip.Addr, bool) {
	var address netip.Addr
	switch typed := record.(type) {
	case *dns.A:
		address, _ = netip.AddrFromSlice(typed.A.To4())
	case *dns.AAAA:
		address, _ = netip.AddrFromSlice(typed.AAAA.To16())
	}
	return address, address.IsValid()
}

func hintsOf(record *dns.HTTPS) []netip.Addr {
	var hints []netip.Addr
	for _, pair := range record.Value {
		var listed []net.IP
		switch typed := pair.(type) {
		case *dns.SVCBIPv4Hint:
			listed = typed.Hint
		case *dns.SVCBIPv6Hint:
			listed = typed.Hint
		default:
			continue
		}
		for _, ip := range listed {
			if address, ok := netip.AddrFromSlice(ip); ok {
				hints = append(hints, address.Unmap())
			}
		}
	}
	return hints
}

// origin is the name the chain started from, so a rule about `example.ru`
// matches an address under `example.ru.cdn.example.net`.
func origin(name string, aliases map[string]string, asked string) string {
	for depth := 0; depth < 16; depth++ {
		previous, ok := aliases[name]
		if !ok {
			break
		}
		name = previous
	}
	if name == "" {
		return asked
	}
	return name
}

func withPort(upstream []string) []string {
	addresses := make([]string, 0, len(upstream))
	for _, entry := range upstream {
		if entry == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(entry); err == nil {
			addresses = append(addresses, entry)
			continue
		}
		addresses = append(addresses, net.JoinHostPort(entry, "53"))
	}
	return addresses
}
