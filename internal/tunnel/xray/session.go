package xray

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"

	"verqis-service/internal/geostore"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"
	"verqis.local/netkit/resolverprobe"
	"verqis.local/xrayprobe"
	"verqis.local/xrayprobe/dials"
	"verqis.local/xrayprobe/swap"
)

// AdapterName is the tun2socks adapter, not `tun2` as in the original client.
const AdapterName = "VerqisXRay"

// The IPv4 address is the original's. The unique-local IPv6 one exists only so
// Windows accepts a route for 2000::/3.
const (
	tunAddressV4 = "10.33.0.2/32"
	tunAddressV6 = "fd42:a91e:5c1d::2/128"
)

var (
	ErrAdapterFailed = errors.New("the tun adapter could not be created")
	ErrStartFailed   = errors.New("xray failed to start")
)

// adapterTimeout covers a first run, when the driver is installed too.
const adapterTimeout = 15 * time.Second

// xray-core's controllers append to a global slice, so they are registered once
// and read the way of the newest live binding. A closing session hands the dials
// back to the one still running beside it.
var (
	controllers  sync.Once
	registration error

	bindings sync.Mutex
	bound    []*binding
	current  atomic.Pointer[binding]
)

// binding is one core's claim on the dials. Its way follows the uplink even
// while a newer claim is the one read.
type binding struct {
	way atomic.Pointer[dialWay]

	// passing is a question's, let go of before the next one may be over.
	passing bool
}

// point moves the claim's dials to [way], nil keeps the current one.
func (b *binding) point(way *dialWay) {
	if b != nil && way != nil {
		b.way.Store(way)
	}
}

func (b *binding) pointed() *dialWay {
	if b == nil {
		return nil
	}
	return b.way.Load()
}

// dialWay is where the core's dials leave: by [index], unless another adapter's
// route holds the destination, as with no tunnel. A destination of the other
// family than [index] was chosen for leaves by that family's uplink.
type dialWay struct {
	index  uint32
	routes route.Physical

	// server is the address [index] was chosen for, v4 and v6 are the uplinks of each family.
	server netip.Addr
	v4, v6 uint32
}

// wayOut is the way of a core whose server [endpoint] leaves by [index].
func wayOut(index uint32, physical route.Physical, local []route.LocalRoute, endpoint netip.Addr) *dialWay {
	return &dialWay{
		index:  index,
		routes: physical.WithLocalRoutes(local),
		server: endpoint.Unmap(),
		v4:     physical.V4.Index,
		v6:     physical.V6.Index,
	}
}

func (u *dialWay) indexFor(address string) uint32 {
	if host, _, err := net.SplitHostPort(address); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			ip = ip.Unmap()
			// The door of a first hop: pinned to an uplink it would leave the machine.
			if ip.IsLoopback() {
				return 0
			}
			host := netip.PrefixFrom(ip, ip.BitLen())
			if _, index, named, found := u.routes.ThroughGateway(host); named && found {
				return index
			}
			if held, found := u.routes.RouteHolding(host); found {
				return held.Index
			}
			if uplink := u.uplinkOf(ip); uplink != 0 {
				return uplink
			}
		}
	}
	return u.index
}

// uplinkOf is the uplink of [ip]'s family when [index] was chosen for the other one, else zero.
func (u *dialWay) uplinkOf(ip netip.Addr) uint32 {
	if !u.server.IsValid() || ip.Is6() == u.server.Is6() {
		return 0
	}
	if ip.Is6() {
		return u.v6
	}
	return u.v4
}

// Session is one running XRay tunnel: the core, the userspace stack in front of
// it, and the adapter both of them share.
type Session struct {
	// mutex keeps the adapter and the instance from closing while counters are read.
	mutex    sync.Mutex
	closed   bool
	instance *core.Instance
	stack    *userspaceStack
	adapter  *route.Adapter
	uplink   *binding
	hop      Hop
	remote   []string

	counts remoteCounts
	// selectors are those of counts the session's own tunnel does not go by.
	selectors remoteCounts

	// config is what the adapter and the stack were laid for.
	config      *Config
	readNetwork func(exclude uint64) (route.Physical, error)
	// carriesIPv6 is whether the kernel took the family on the adapter at start.
	carriesIPv6 bool
}

// ErrNeedsRestart is a config that changes more than the core's document: the
// adapter, its routes or the server they leave room for.
var ErrNeedsRestart = errors.New("the change needs the session raised again")

// ErrBeyondOutbounds is the answer of [Session.Swap] to a change beyond the
// outbounds of the document: only a restart of the core takes it.
var ErrBeyondOutbounds = swap.ErrBeyondOutbounds

// assetLocation is the environment form of xray-core's geo table location.
const assetLocation = "XRAY_LOCATION_ASSET"

// pointedByHand is read once at start, before this file sets the variable itself.
var pointedByHand = sync.OnceValue(func() bool {
	_, set := os.LookupEnv(assetLocation)
	return set
})

// pointAtGeoData points the core at the downloaded tables before every session,
// unless set outside the process. The executable's directory holds none.
func pointAtGeoData() {
	if pointedByHand() {
		return
	}
	directory, err := geostore.Directory()
	if err != nil {
		logging.Printf("the location of the geo tables is unknown: %v", err)
		return
	}
	if err := os.Setenv(assetLocation, directory); err != nil {
		logging.Printf("the geo tables could not be pointed at: %v", err)
	}
}

// Start raises the uplink binding, the core, the stack feeding it, and then the
// adapter's addresses and routes, each needing the one before.
func Start(config *Config) (*Session, error) {
	// Before the adapter exists, so nothing of this tunnel is in the table yet.
	physical, err := route.PhysicalInterface(config.Beside)
	if err != nil && !errors.Is(err, route.ErrNoGateway) {
		physical.Unread = waysUnread
	}
	index, err := uplinkIndexFor(config, physical)
	if err != nil {
		return nil, fmt.Errorf("%w: no route to the server: %v", ErrStartFailed, err)
	}
	uplink, err := bindOutgoingTo(wayOut(index, physical, config.LocalRoutes, config.Endpoint))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}

	hop, err := raiseHop(config, physical)
	if err != nil {
		release(uplink)
		return nil, err
	}

	instance, err := startCore(config.Document)
	if err != nil {
		closeHop(hop)
		release(uplink)
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}

	session := &Session{
		instance: instance, uplink: uplink, hop: hop, remote: config.RemoteTags, config: config,
	}
	prepareAdapter()
	if session.stack, err = startStack(
		AdapterName, config.MTU, config.ProxyURL(), config.IPv6 == IPv6Refused,
	); err != nil {
		session.Close()
		return nil, fmt.Errorf("%w: %w", ErrAdapterFailed, err)
	}

	adapter, err := route.Find(AdapterName, adapterTimeout)
	if err != nil {
		session.Close()
		return nil, fmt.Errorf("%w: %v", ErrAdapterFailed, err)
	}
	session.adapter = adapter
	session.carriesIPv6 = adapterCarriesIPv6(adapter)

	if err = adapter.Apply(planFor(config, session.carriesIPv6)); err != nil {
		session.Close()
		return nil, fmt.Errorf("%w: %w", ErrAdapterFailed, err)
	}
	xnet.ForgetLocalAddresses()
	// Answers cached before the adapter had resolvers came from the network under the tunnel.
	if err = route.FlushResolverCache(); err != nil {
		logging.Printf("the DNS cache keeps answers from before the tunnel: %v", err)
	}
	return session, nil
}

// uplinkIndexFor is the interface the core dials its server through. Beside
// another session it is the way past that session's adapter, and [physical] is
// read beside [config.Beside].
func uplinkIndexFor(config *Config, physical route.Physical) (uint32, error) {
	if config.Beside == 0 && config.Hop == nil {
		return route.InterfaceIndexFor(config.Endpoint)
	}
	way, err := wayTowards(physical, config.Endpoint, config.Hop != nil)
	return way.Index, err
}

// wayTowards is the uplink [endpoint] leaves by, [route.Physical.UplinkFor]. Behind
// a first hop it is reached through the hop's door, so only the family counts and
// a family without a way out falls back to the one the machine has.
func wayTowards(physical route.Physical, endpoint netip.Addr, chained bool) (route.Gateway, error) {
	if !chained {
		if way, found := physical.UplinkFor(endpoint); found {
			return way, nil
		}
		return route.Gateway{}, fmt.Errorf("no way out of the machine reaches %v", endpoint)
	}
	way := physical.V4
	if endpoint.Unmap().Is6() {
		way = physical.V6
	}
	if !way.Found() {
		way = physical.Interface()
	}
	if !way.Found() {
		return route.Gateway{}, fmt.Errorf("no way out of the machine reaches %v", endpoint)
	}
	return way, nil
}

// AdapterLUID identifies the tun adapter to the kill switch.
func (s *Session) AdapterLUID() uint64 {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed || s.adapter == nil {
		return 0
	}
	return s.adapter.LUID()
}

// Statistics come off the adapter, as for AmneziaWG.
func (s *Session) Statistics() (route.Counters, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed || s.adapter == nil {
		return route.Counters{}, ErrAdapterFailed
	}
	return s.adapter.Counters()
}

// RemoteTraffic is what went to the server and came back, read from the core.
// The adapter also carries what tun2socks answers on its own.
func (s *Session) RemoteTraffic() (route.Counters, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed || s.instance == nil {
		return route.Counters{}, ErrAdapterFailed
	}
	return s.counts.total(s.remote, s.counted), nil
}

// SelectorTraffic is the part of [Session.RemoteTraffic] other servers than the
// session's own carried, and runs on across a reload as the whole does.
func (s *Session) SelectorTraffic() (route.Counters, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed || s.instance == nil {
		return route.Counters{}, ErrAdapterFailed
	}
	return s.selectors.total(selectorTags(s.remote, s.config.TunnelTags), s.counted), nil
}

func selectorTags(remote, tunnel []string) []string {
	return slices.DeleteFunc(slices.Clone(remote), func(tag string) bool { return slices.Contains(tunnel, tag) })
}

// TunnelTraffic is [Session.RemoteTraffic] of the session's own tunnel, since the core started.
func (s *Session) TunnelTraffic() (route.Counters, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed || s.instance == nil {
		return route.Counters{}, ErrAdapterFailed
	}
	sent, received := trafficOf(s.instance, s.config.TunnelTags)
	return route.Counters{SentBytes: sent, ReceivedBytes: received}, nil
}

func (s *Session) counted(tag string) route.Counters {
	sent, received := trafficOf(s.instance, []string{tag})
	return route.Counters{SentBytes: sent, ReceivedBytes: received}
}

// remoteCounts carry what the outbounds reaching a server counted across a reload, and
// across a swap that moves a tag between a server and the network under the tunnel.
type remoteCounts struct {
	carried route.Counters
	// joined is what a tag had counted before it reached a server.
	joined map[string]route.Counters
}

func (r *remoteCounts) total(remote []string, read func(tag string) route.Counters) route.Counters {
	total := r.carried
	for _, tag := range remote {
		total = plus(total, r.since(tag, read(tag)))
	}
	return total
}

func (r *remoteCounts) since(tag string, now route.Counters) route.Counters {
	joined := r.joined[tag]
	return route.Counters{
		SentBytes:     now.SentBytes - min(now.SentBytes, joined.SentBytes),
		ReceivedBytes: now.ReceivedBytes - min(now.ReceivedBytes, joined.ReceivedBytes),
	}
}

// swap carries what a tag leaving [was] counted, and counts a tag joining [is] from now.
func (r *remoteCounts) swap(was, is []string, read func(tag string) route.Counters) {
	for _, tag := range was {
		if !slices.Contains(is, tag) {
			r.carried = plus(r.carried, r.since(tag, read(tag)))
			delete(r.joined, tag)
		}
	}
	for _, tag := range is {
		if slices.Contains(was, tag) {
			continue
		}
		if r.joined == nil {
			r.joined = map[string]route.Counters{}
		}
		r.joined[tag] = read(tag)
	}
}

// restart carries all [remote] counted, before its core closes.
func (r *remoteCounts) restart(remote []string, read func(tag string) route.Counters) {
	r.carried = r.total(remote, read)
	r.joined = nil
}

func plus(a, b route.Counters) route.Counters {
	return route.Counters{SentBytes: a.SentBytes + b.SentBytes, ReceivedBytes: a.ReceivedBytes + b.ReceivedBytes}
}

// tunnel is the running core, nil for a closed session, with the outbounds of its tunnel.
func (s *Session) tunnel() (*core.Instance, []string) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed {
		return nil, nil
	}
	return s.instance, s.config.TunnelTags
}

// Answers asks the page through the session's own entrances, which tells a
// silent server from a long upload, as the counters read both as quiet.
func (s *Session) Answers(ctx context.Context) bool {
	instance, tags := s.tunnel()
	if instance == nil {
		return false
	}
	_, err := xrayprobe.AskRunning(ctx, instance, tags)
	return err == nil
}

// ResolverAnswers asks the resolver at [resolver] through the session's own
// entrances, over UDP where [datagram] insists. A closed session answers [ErrNoRouter].
func (s *Session) ResolverAnswers(ctx context.Context, resolver netip.AddrPort, datagram bool) (bool, error) {
	instance, tags := s.tunnel()
	if instance == nil {
		return false, ErrNoRouter
	}
	return xrayprobe.ResolverAnswers(ctx, instance, tags, resolver, datagram)
}

// Lookup asks the resolver at [resolver] about [name] through the session's
// outbounds, past the core's routing.
func (s *Session) Lookup(ctx context.Context, resolver netip.AddrPort, name string) (resolverprobe.Side, error) {
	instance, tags := s.tunnel()
	if instance == nil {
		return resolverprobe.Side{}, ErrNoRouter
	}
	return xrayprobe.Lookup(ctx, instance, tags, resolver, name)
}

// Inbound is the SOCKS port the stack dials, which a reload keeps.
func (s *Session) Inbound() *Inbound {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return &Inbound{
		Listen:   s.config.SocksListen,
		Port:     s.config.SocksPort,
		User:     s.config.SocksUser,
		Password: s.config.SocksPassword,
	}
}

// Resolved are the addresses the running document reached its server names by.
func (s *Session) Resolved() map[string]netip.Addr {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.config.Resolved
}

// Swap gives the running core [config]'s document by replacing the outbounds it changes,
// and answers whether flows ended with them. Anything more answers [ErrBeyondOutbounds].
func (s *Session) Swap(config *Config) (dropped bool, err error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed || s.instance == nil {
		return false, ErrNoRouter
	}
	if !sameAdapter(s.config, config) || !bytes.Equal(s.config.HopIdentity, config.HopIdentity) {
		return false, ErrBeyondOutbounds
	}
	plan, err := swap.Compare(s.config.Document, config.Document)
	if err != nil {
		return false, err
	}
	way, err := s.wayTo(config)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	resolversMove, err := s.moveResolvers(config)
	if err != nil {
		return false, err
	}
	previousWay := s.uplink.pointed()
	s.uplink.point(way)
	if _, dropped, err = plan.Apply(s.instance); err != nil {
		s.uplink.point(previousWay)
		if resolversMove {
			s.putResolversBack()
		}
		return false, err
	}
	s.counts.swap(s.remote, config.RemoteTags, s.counted)
	s.selectors.swap(selectorTags(s.remote, s.config.TunnelTags),
		selectorTags(config.RemoteTags, config.TunnelTags), s.counted)
	s.remote = config.RemoteTags
	if resolversMove {
		if err := route.FlushResolverCache(); err != nil {
			logging.Printf("the DNS cache keeps the old server's answers: %v", err)
		}
	}
	if !bytes.Equal(s.config.Document, config.Document) {
		reality.ForgetKeyShare()
	}
	s.config = config
	return dropped, nil
}

// Reload replaces the core with one running [config]'s document under the same
// adapter and stack. The old core's connections are closed and the adapter the
// kill switch holds stays. A core that does not start leaves none.
func (s *Session) Reload(config *Config) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed || s.instance == nil {
		return ErrNoRouter
	}
	if !sameAdapter(s.config, config) {
		return ErrNeedsRestart
	}
	way, err := s.wayTo(config)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	// Raised before the core goes, so a hop that does not rise leaves the session intact.
	hop, moves, err := s.nextHop(config)
	if err != nil {
		return err
	}
	resolversMove, err := s.moveResolvers(config)
	if err != nil {
		if hop != nil {
			closeHop(hop)
		}
		return err
	}
	s.counts.restart(s.remote, s.counted)
	s.selectors.restart(selectorTags(s.remote, s.config.TunnelTags), s.counted)
	if err := s.instance.Close(); err != nil {
		logging.Printf("could not close the core: %v", err)
	}
	dials.CloseStopped()
	s.instance = nil

	previousWay := s.uplink.pointed()
	s.uplink.point(way)
	instance, err := startCore(config.Document)
	if err != nil {
		// The old server is put back, so a refused switch keeps the session.
		s.uplink.point(previousWay)
		if hop != nil {
			closeHop(hop)
		}
		if resolversMove {
			s.putResolversBack()
		}
		if back, again := startCore(s.config.Document); again == nil {
			s.instance = back
		} else {
			logging.Printf("could not raise the core again: %v", again)
		}
		return fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	s.instance = instance
	s.remote = config.RemoteTags
	if moves {
		closeHop(s.hop)
		s.hop = hop
	}
	if resolversMove {
		if err := route.FlushResolverCache(); err != nil {
			logging.Printf("the DNS cache keeps the old server's answers: %v", err)
		}
	}
	s.config = config
	return nil
}

// moveResolvers gives the adapter [config]'s resolvers and answers whether they moved.
func (s *Session) moveResolvers(config *Config) (bool, error) {
	resolvers := usableResolvers(config.DNS, s.carriesIPv6)
	if s.adapter == nil || slices.Equal(usableResolvers(s.config.DNS, s.carriesIPv6), resolvers) {
		return false, nil
	}
	if err := s.adapter.SetResolvers(resolvers); err != nil {
		s.putResolversBack()
		return false, fmt.Errorf("%w: resolvers: %v", ErrNeedsRestart, err)
	}
	return true, nil
}

func (s *Session) putResolversBack() {
	if err := s.adapter.SetResolvers(usableResolvers(s.config.DNS, s.carriesIPv6)); err != nil {
		logging.Printf("the adapter keeps the other server's resolvers: %v", err)
	}
}

// nextHop raises [config]'s first hop beside the running one if it differs, and
// answers whether the running one gives way. A hop that does not rise asks for a restart.
func (s *Session) nextHop(config *Config) (Hop, bool, error) {
	if bytes.Equal(s.config.HopIdentity, config.HopIdentity) {
		return nil, false, nil
	}
	if config.Hop == nil {
		return nil, true, nil
	}
	var physical route.Physical
	if s.adapter != nil {
		var err error
		if physical, err = s.network(); err != nil {
			return nil, false, fmt.Errorf("%w: %v", ErrNeedsRestart, err)
		}
	}
	hop, err := raiseHop(config, physical)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrNeedsRestart, err)
	}
	return hop, true, nil
}

func startCore(document []byte) (*core.Instance, error) {
	pointAtGeoData()
	forgetLoadedGeoData()
	reality.ForgetKeyShare()
	// The core opens both tables only while it starts, and a pair is whole only between installs.
	release := geostore.Pin()
	defer release()
	return core.StartInstance("json", document)
}

// wayTo is the interface the core dials [next]'s server through, past the
// tunnel, nil keeps the current one.
func (s *Session) wayTo(next *Config) (*dialWay, error) {
	if s.adapter == nil || !wayMoves(s.config, next) {
		return nil, nil
	}
	physical, err := s.network()
	if err != nil {
		return nil, err
	}
	return wayFor(next, physical)
}

// wayMoves answers whether [next] leaves another way than [running]: a first
// hop that comes or goes changes the family the server is reached by, even at
// the same address.
func wayMoves(running, next *Config) bool {
	return next.Endpoint != running.Endpoint || (next.Hop != nil) != (running.Hop != nil)
}

func wayFor(config *Config, physical route.Physical) (*dialWay, error) {
	way, err := wayTowards(physical, config.Endpoint, config.Hop != nil)
	if err != nil {
		return nil, err
	}
	return wayOut(way.Index, physical, config.LocalRoutes, config.Endpoint), nil
}

// Another server keeps the adapter when only its address and resolvers differ.
// A first hop may move, come or go.
func sameAdapter(running, next *Config) bool {
	return slices.Equal(running.Routes, next.Routes) &&
		running.RouteMetric == next.RouteMetric &&
		running.MTU == next.MTU &&
		running.IPv6 == next.IPv6 &&
		running.ProxyURL() == next.ProxyURL()
}

// Close is safe on a half-started session and on a closed one.
func (s *Session) Close() {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed {
		return
	}
	s.closed = true

	release(s.uplink)
	if s.stack != nil {
		adapterCloses.within("closing the adapter", s.stack.Close)
	}
	if s.adapter != nil {
		adapterCloses.within("clearing the adapter", func() {
			s.adapter.Clear()
			if err := route.FlushResolverCache(); err != nil {
				logging.Printf("the DNS cache keeps answers from the tunnel: %v", err)
			}
		})
	}
	if s.instance != nil {
		if err := s.instance.Close(); err != nil {
			logging.Printf("could not close the core: %v", err)
		}
		dials.CloseStopped()
	}
	closeHop(s.hop)
}

const waysUnread = route.UnreadV4 | route.UnreadV6 | route.UnreadSubnets

var errNetworkUnread = errors.New("a part of the network would not read, the dials keep its last way")

// network is the network past the adapter, a part that would not read as the dials last had it.
func (s *Session) network() (route.Physical, error) {
	read := s.readNetwork
	if read == nil {
		read = route.PhysicalInterface
	}
	physical, err := read(s.adapter.LUID())
	if err != nil {
		return route.Physical{}, err
	}
	if way := s.uplink.pointed(); way != nil {
		physical = physical.Keeping(way.routes)
	}
	return physical, nil
}

func (s *Session) NetworkRead() bool {
	way := s.uplink.pointed()
	return way == nil || way.routes.Unread&waysUnread == 0
}

// Rebind points the core's next dials at the interface that leaves the machine past the tunnel. Connections over the
// old one die with it. A network read in part moves what was read and is an error.
func (s *Session) Rebind(endpoint netip.Addr) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed || s.adapter == nil {
		return nil
	}
	physical, err := s.network()
	if err != nil {
		return err
	}
	var moved error
	if s.hop != nil {
		moved = s.hop.Rebind(physical)
	}
	way, err := wayTowards(physical, endpoint, s.hop != nil)
	if err != nil {
		return errors.Join(moved, err)
	}
	s.uplink.point(wayOut(way.Index, physical, s.config.LocalRoutes, endpoint))
	if !s.NetworkRead() {
		return errors.Join(moved, errNetworkUnread)
	}
	return moved
}

// Explain asks the router of this session's core, a closed session has none.
func (s *Session) Explain(name string, addresses []netip.Addr) ([]Route, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed || s.instance == nil {
		return nil, ErrNoRouter
	}
	return Explain(s.instance, name, addresses)
}

// adapterCarriesIPv6 counts an unreadable answer as a yes: an adapter takes either family unless the machine
// switched IPv6 off.
func adapterCarriesIPv6(adapter *route.Adapter) bool {
	carries, err := adapter.CarriesIPv6()
	if err != nil {
		logging.Printf("xray: whether the adapter carries IPv6 did not read, taken for yes: %v", err)
		return true
	}
	return carries
}

// planFor gives no IPv6 address to an adapter the system keeps the family off: it
// would be refused, and with it the whole session. The routes stay for the adapter to refuse.
func planFor(config *Config, carriesIPv6 bool) route.Plan {
	routes := config.Routes
	if len(routes) == 0 {
		routes = route.SplitDefault()
	}
	addresses := []netip.Prefix{netip.MustParsePrefix(tunAddressV4)}
	switch {
	case config.IPv6 == IPv6Bypassed:
		routes = slices.DeleteFunc(slices.Clone(routes), func(prefix netip.Prefix) bool {
			return prefix.Addr().Is6()
		})
	case carriesIPv6:
		addresses = append(addresses, netip.MustParsePrefix(tunAddressV6))
	}
	return route.Plan{
		Addresses: addresses,
		Routes:    routes,
		DNS:       usableResolvers(config.DNS, carriesIPv6),
		Metric:    config.RouteMetric,
		MTU:       config.MTU,
	}
}

// usableResolvers leaves out the IPv6 resolvers of an adapter without the
// family: nothing would reach them.
func usableResolvers(dns []netip.Addr, carriesIPv6 bool) []netip.Addr {
	if carriesIPv6 {
		return dns
	}
	return slices.DeleteFunc(slices.Clone(dns), func(address netip.Addr) bool {
		return address.Unmap().Is6()
	})
}

func bindOutgoingTo(way *dialWay) (*binding, error) {
	if err := registerControllers(); err != nil {
		return nil, err
	}
	return bind(&binding{}, way), nil
}

func bind(claim *binding, way *dialWay) *binding {
	claim.way.Store(way)
	bindings.Lock()
	defer bindings.Unlock()
	bound = append(bound, claim)
	current.Store(claim)
	return claim
}

// registerControllers comes before any core starts, the proxy mode's too: the
// dial ledger replaces the core's dialer, after which it refuses controllers.
func registerControllers() error {
	controllers.Do(func() {
		registration = errors.Join(
			internet.RegisterDialerController(bindSocket),
			internet.RegisterListenerController(bindSocket),
		)
		dials.Install()
	})
	return registration
}

func release(claim *binding) {
	if claim == nil {
		return
	}
	bindings.Lock()
	defer bindings.Unlock()
	bound = slices.DeleteFunc(bound, func(held *binding) bool { return held == claim })
	if len(bound) == 0 {
		current.Store(nil)
		return
	}
	current.Store(bound[len(bound)-1])
}

// bindSocket keeps the core's connection to the server off the tunnel, whose
// split-default routes cover the server too. The way is read per dial, since the
// controller outlives sessions.
func bindSocket(network, address string, connection syscall.RawConn) error {
	var index uint32
	if way := current.Load().pointed(); way != nil {
		index = way.indexFor(address)
	}
	return route.BindControl(index)(network, address, connection)
}
