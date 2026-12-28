// Package tgrelay is the Telegram relay of the desktop: a SOCKS5 port on
// loopback that carries Telegram's connections to its datacenters over a
// WebSocket, with a session or without one. The service keeps the port across restarts.
package tgrelay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"
	"verqis.local/netkit/proxyport"
	"verqis.local/netkit/race"
	"verqis.local/netkit/socks5"
	"verqis.local/netkit/telegram"
)

// Settings are what the client states, the endpoints included: the service
// starts the port from its own copy at boot.
type Settings struct {
	Enabled  bool   `json:"enabled"`
	Port     uint16 `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	telegram.Endpoints
}

func (s Settings) same(other Settings) bool {
	return s.Enabled == other.Enabled && s.Port == other.Port &&
		s.User == other.User && s.Password == other.Password &&
		slices.Equal(s.Fronting, other.Fronting) &&
		slices.Equal(s.Workers, other.Workers) &&
		slices.Equal(s.Community, other.Community)
}

// ErrInvalid is a port to open with no number or no credentials: without them
// any program on the machine could send its traffic past the kill switch.
var ErrInvalid = errors.New("the telegram relay needs a port, a user and a password")

// The states of the port.
const (
	StateOff       = "off"
	StateListening = "listening"
	// The port would not open.
	StateFailed = "failed"
)

type Status struct {
	State string `json:"state"`
	Port  uint16 `json:"port,omitempty"`
	// Held is a port that refuses every flow while the kill switch blocks with
	// no tunnel up.
	Held bool `json:"held,omitempty"`
}

// Host owns the port and the document it is kept in.
type Host struct {
	path    string
	egress  func() killswitch.Egress
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	writes  jsonstore.OwedWrite
	// reread, when set, stands in for the paced retries of a failed read.
	reread func(read func() (done bool))

	// changing keeps the settings in force and the ones written down the same.
	changing sync.Mutex

	mutex    sync.Mutex
	settings Settings
	port     *proxyport.Port
	relay    *telegram.Relay
	failed   bool
	// unread is a document a previous run wrote that would not read yet, the first client's settings outrank it.
	unread bool
	// ended closes the flows of the port being replaced.
	ended context.CancelFunc
	// saidHeld is said once a run of refusals, not once a flow.
	saidHeld atomic.Bool

	// outbound are the sockets the relay holds open, the filters let them pass so they are cut when egress shuts.
	outboundMutex sync.Mutex
	outbound      map[*outbound]struct{}
}

func New(data string, egress func() killswitch.Egress) *Host {
	host := &Host{
		path:    filepath.Join(data, "telegram-relay.json"),
		egress:  egress,
		resolve: route.ResolveEndpoint,
	}
	host.writes.What = "the telegram relay"
	return host
}

// Restore opens the port a previous run kept, before any client states one. A
// read that failed is tried again until it succeeds or a client states one.
func (h *Host) Restore() {
	h.mutex.Lock()
	h.unread = true
	h.mutex.Unlock()
	jsonstore.Recall(h.path, "the telegram relay could not be read", h.reread, func(saved Settings) {
		h.mutex.Lock()
		defer h.mutex.Unlock()
		if h.unread {
			h.unread = false
			h.applyLocked(saved)
		}
	})
}

// Set applies [settings] and writes them down. A failed write is owed and
// answered, with the port as asked for in force.
func (h *Host) Set(settings Settings) (Status, error) {
	if settings.Enabled && (settings.Port == 0 || settings.User == "" || settings.Password == "") {
		return Status{}, ErrInvalid
	}
	h.changing.Lock()
	defer h.changing.Unlock()
	h.mutex.Lock()
	h.unread = false
	h.applyLocked(settings)
	status := h.statusLocked()
	h.mutex.Unlock()
	return status, h.writes.Put(func() error { return jsonstore.Save(h.path, settings) })
}

func (h *Host) Status() Status {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	return h.statusLocked()
}

// Forget closes the port and writes down that there is none.
func (h *Host) Forget() error {
	_, err := h.Set(Settings{})
	return err
}

// Owed is whether the document lags behind what is in force.
func (h *Host) Owed() bool { return h.writes.Owed() }

// Settle makes one more attempt now at a write still owed, for a service that
// will not be there for the retry.
func (h *Host) Settle() error { return h.writes.Settle() }

// EgressMoved cuts the flows already carried once the kill switch shuts egress:
// a flow opened before it would otherwise go on past the filters.
func (h *Host) EgressMoved() {
	h.outboundMutex.Lock()
	if h.egress() != killswitch.EgressShut {
		h.outboundMutex.Unlock()
		return
	}
	cut := h.outbound
	h.outbound = nil
	h.outboundMutex.Unlock()
	if len(cut) > 0 {
		logging.Printf("the telegram relay cuts %d connections: the kill switch blocks with no tunnel up", len(cut))
	}
	for connection := range cut {
		_ = connection.Conn.Close()
	}
}

// NetworkMoved forgets which endpoints failed: on another network they may carry.
func (h *Host) NetworkMoved() {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if h.relay != nil {
		h.relay.NetworkChanged()
	}
}

// hold keeps [connection] to be cut when egress shuts, unless it already has:
// the check and the keeping are one step against [Host.EgressMoved].
func (h *Host) hold(connection net.Conn) (net.Conn, error) {
	h.outboundMutex.Lock()
	defer h.outboundMutex.Unlock()
	if h.egress() == killswitch.EgressShut {
		_ = connection.Close()
		return nil, ErrHeld
	}
	held := &outbound{Conn: connection, host: h}
	if h.outbound == nil {
		h.outbound = make(map[*outbound]struct{})
	}
	h.outbound[held] = struct{}{}
	return held, nil
}

type outbound struct {
	net.Conn
	host *Host
}

func (o *outbound) Close() error {
	o.host.outboundMutex.Lock()
	delete(o.host.outbound, o)
	o.host.outboundMutex.Unlock()
	return o.Conn.Close()
}

// Check asks every datacenter through [endpoints] the way a flow of the port
// would leave now, whether or not the port is open.
func (h *Host) Check(ctx context.Context, endpoints telegram.Endpoints) ([]telegram.Reach, error) {
	if h.egress() == killswitch.EgressShut {
		return nil, ErrHeld
	}
	return telegram.New(dialer{h}, endpoints, nil).Check(ctx), nil
}

// ErrHeld is a check the kill switch would block, which asks nothing.
var ErrHeld = errors.New("the kill switch blocks everything outside a tunnel")

func (h *Host) statusLocked() Status {
	switch {
	case h.port != nil:
		return Status{State: StateListening, Port: h.settings.Port, Held: h.egress() == killswitch.EgressShut}
	case h.failed:
		return Status{State: StateFailed, Port: h.settings.Port}
	}
	return Status{State: StateOff}
}

func (h *Host) applyLocked(settings Settings) {
	if settings.same(h.settings) && (h.port != nil || !settings.Enabled) {
		return
	}
	h.closeLocked()
	h.settings = settings
	h.failed = false
	if !settings.Enabled {
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	relay := telegram.New(dialer{h}, settings.Endpoints, logLine)
	port := &proxyport.Port{
		Listen:   netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), settings.Port),
		User:     settings.User,
		Password: settings.Password,
		Dial: func(_ context.Context, where socks5.Target) (net.Conn, error) {
			return h.open(ctx, relay, where)
		},
		Log: logLine,
	}
	if err := port.Start(); err != nil {
		cancel()
		h.failed = true
		logging.Printf("the telegram relay could not open port %d: %v", settings.Port, err)
		return
	}
	h.port, h.relay, h.ended = port, relay, cancel
	logging.Printf("the telegram relay listens on port %d", settings.Port)
}

func (h *Host) closeLocked() {
	if h.port == nil {
		return
	}
	h.ended()
	h.port.Close()
	h.port, h.relay, h.ended = nil, nil, nil
}

// open takes a connect to a datacenter and hands back the near end of a pipe
// the relay serves. Anything else the port refuses: it carries Telegram alone,
// and a program pointed at it gets nothing past the kill switch or the tunnel.
func (h *Host) open(ctx context.Context, relay *telegram.Relay, where socks5.Target) (net.Conn, error) {
	if where.Named() {
		return nil, proxyport.ErrRefused
	}
	dc, ok := relay.Match(where.Address)
	if !ok {
		return nil, proxyport.ErrRefused
	}
	if h.egress() == killswitch.EgressShut {
		if !h.saidHeld.Swap(true) {
			logging.Printf("the telegram relay refuses its flows while the kill switch blocks with no tunnel up")
		}
		return nil, proxyport.ErrRefused
	}
	h.saidHeld.Store(false)

	near, far := net.Pipe()
	destination := netip.AddrPortFrom(where.Address, where.Port)
	flowCtx, leave := context.WithCancel(ctx)
	go func() {
		defer leave()
		if _, _, unclaimed := relay.Serve(flowCtx, dc, destination, far); unclaimed != nil {
			_ = far.Close()
		}
	}()
	return &flow{Conn: near, leave: leave}, nil
}

// flow is the near end of a relayed pipe: the client closing it calls off the
// datacenter the relay is still looking for on its behalf.
type flow struct {
	net.Conn
	leave context.CancelFunc
}

func (f *flow) Close() error {
	f.leave()
	return f.Conn.Close()
}

func logLine(line string) { logging.Printf("%s", line) }

// dialer opens the WebSocket side the way the service's other unbound sockets
// leave: through a tunnel where one is up, and with the names asked of
// encrypted resolvers where none is, since the network's own may poison them.
type dialer struct {
	host *Host
}

func (d dialer) Dial(ctx context.Context, hostport string) (net.Conn, error) {
	name, portText, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}
	var addresses []netip.Addr
	switch d.host.egress() {
	case killswitch.EgressShut:
		return nil, ErrHeld
	case killswitch.EgressTunnel:
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	default:
		addresses, err = d.host.resolve(ctx, name)
	}
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("%s has no address", name)
	}
	var plain net.Dialer
	connection, err := race.Dial(ctx, addresses, func(ctx context.Context, address netip.Addr) (net.Conn, error) {
		return plain.DialContext(ctx, "tcp", netip.AddrPortFrom(address.Unmap(), uint16(port)).String())
	})
	if err != nil {
		return nil, err
	}
	return d.host.hold(connection)
}
