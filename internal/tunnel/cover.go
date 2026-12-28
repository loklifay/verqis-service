package tunnel

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"verqis-service/internal/logging"
	"verqis-service/internal/route"

	"verqis.local/wgextras"
)

const (
	coverShutdownLimit = 2 * time.Second

	// The IP header in front of the message, and the echo's own eight bytes.
	coverHeaderV4 = 20
	coverHeaderV6 = 40
	coverEchoHead = 8
)

type coverAdapter interface {
	WaitForAddress(address netip.Addr, wait time.Duration) error
	MTU(v6 bool) (int, error)
	Counters() (route.Counters, error)
}

// startCover raises the generator for a session that asked for one, once the
// adapter exists: the source address, the route and the counters are all on it.
func (c *Controller) startCover(generation int, adapter coverAdapter) {
	c.mutex.Lock()
	if c.generation != generation {
		c.mutex.Unlock()
		return
	}
	c.coverStand = adapter
	profile := c.coverProfile
	c.mutex.Unlock()

	if !profile.Sendable() {
		return
	}
	source, found := coverSourceFor(profile)
	if !found {
		logging.Printf("cover has no address of its own to send from")
		return
	}
	// The socket binds to an adapter address that appears after the adapter.
	if err := adapter.WaitForAddress(source, adapterWait); err != nil {
		logging.Printf("cover waited for the address of the tunnel and it did not appear")
		return
	}
	mtu, err := adapter.MTU(source.Is6())
	if err != nil {
		logging.Printf("cover could not read the size of the tunnel: %v", err)
	}
	if session := c.publishCover(generation, adapter, source, mtu); session != nil {
		session.Go(session.run)
	}
}

// publishCover stores the generator the profile asks for now, as the wait for the address may outlive the session or
// the profile. A generator already sending there stays.
func (c *Controller) publishCover(
	generation int,
	adapter coverAdapter,
	source netip.Addr,
	mtu int,
) *coverSession {
	c.mutex.Lock()
	profile := c.coverProfile
	fresh, found := coverSourceFor(profile)
	if c.generation != generation || !profile.Sendable() || !found || fresh != source {
		c.mutex.Unlock()
		return nil
	}
	if running := c.cover.Load(); running != nil && running.aims(profile) {
		c.mutex.Unlock()
		return nil
	}
	session := newCoverSession(profile.Plan.Capped(mtu), adapter, source, profile.Targets)
	session.mtu = mtu
	previous := c.cover.Swap(session)
	c.mutex.Unlock()

	if previous != nil {
		c.coverSpent.Retire(previous.CoverGenerator, coverShutdownLimit)
	}
	return session
}

// coverSourceFor is the tunnel address of the first target's family.
func coverSourceFor(profile TrafficCover) (netip.Addr, bool) {
	for _, target := range profile.Targets {
		for _, source := range profile.Source {
			if source.Is6() == target.Is6() {
				return source, true
			}
		}
	}
	return netip.Addr{}, false
}

// coverSession is the Windows generator: the engine belongs to another service,
// so cover is an echo request from a socket on the tunnel address to a target
// inside the tunnel.
type coverSession struct {
	*wgextras.CoverGenerator

	adapter coverAdapter
	source  netip.Addr
	targets []netip.Addr

	// mtu is the adapter's size in the source's family and caps every plan.
	mtu int

	connection *icmp.PacketConn

	// baseline is what the adapter had carried when the session started.
	baseline uint64

	// packet is reused: only the session's goroutine sends.
	packet []byte
}

func newCoverSession(
	plan wgextras.CoverPlan,
	adapter coverAdapter,
	source netip.Addr,
	targets []netip.Addr,
) *coverSession {
	return &coverSession{
		CoverGenerator: wgextras.NewCoverGenerator(plan),
		adapter:        adapter,
		source:         source,
		targets:        targets,
	}
}

// aims answers whether [profile] sends where this session does.
func (c *coverSession) aims(profile TrafficCover) bool {
	source, found := coverSourceFor(profile)
	return found && source == c.source && slices.Equal(profile.Targets, c.targets)
}

// run opens the socket, finds a target and covers until closed. Nothing goes
// out until something inside the tunnel has answered.
func (c *coverSession) run() {
	connection, err := c.listen()
	if err != nil {
		c.Unreachable()
		logging.Printf("cover could not open a socket inside the tunnel: %v", err)
		return
	}
	c.connection = connection
	defer connection.Close()
	go c.read()

	if counters, err := c.adapter.Counters(); err == nil {
		c.baseline = counters.ReceivedBytes + counters.SentBytes
	}
	c.Cover(c.source, c.targets, c.sessionBytes, c.emit, func(line string) { logging.Printf("%s", line) })
}

// listen binds to the tunnel address, so packets leave by the tunnel interface.
func (c *coverSession) listen() (*icmp.PacketConn, error) {
	network := "ip4:icmp"
	if c.source.Is6() {
		network = "ip6:ipv6-icmp"
	}
	return icmp.ListenPacket(network, c.source.String())
}

// read owns the socket's reads for the whole session, so a late reply to an
// abandoned request is not taken as the answer to the next.
func (c *coverSession) read() {
	buffer := make([]byte, wgextras.MaxCoverSize+coverHeaderV6)
	for {
		select {
		case <-c.Closed():
			return
		default:
		}
		_ = c.connection.SetReadDeadline(time.Now().Add(wgextras.CoverProbeWait))
		read, _, err := c.connection.ReadFrom(buffer)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			return
		}
		c.take(buffer[:read])
	}
}

// take counts one answer and hands its sequence to whoever is waiting for it.
func (c *coverSession) take(packet []byte) {
	body := icmpBody(packet)
	message, err := icmp.ParseMessage(c.protocol(), body)
	if err != nil {
		return
	}
	echo, ours := message.Body.(*icmp.Echo)
	if !ours || echo.ID != wgextras.CoverIdentifier {
		return
	}
	if message.Type != ipv4.ICMPTypeEchoReply && message.Type != ipv6.ICMPTypeEchoReply {
		return
	}

	c.Answered(uint16(echo.Seq), c.header()+coverEchoHead+len(echo.Data))
}

// emit sends one cover packet of exactly [size] bytes, headers included, without
// don't-fragment: cover measures nothing, and its band is capped to the interface.
func (c *coverSession) emit(target netip.Addr, size int, sequence uint16) bool {
	length := size - c.header()
	if length < coverEchoHead {
		return false
	}

	if cap(c.packet) < length {
		c.packet = make([]byte, length)
	}
	packet := c.packet[:length]
	writeEcho(packet, c.echoType(), wgextras.CoverIdentifier, sequence)

	_, err := c.connection.WriteTo(packet, &net.IPAddr{IP: target.AsSlice()})
	return err == nil
}

// writeEcho lays an echo request over the whole of [message] without allocating.
// IPv4 carries its checksum (RFC 792), the kernel checksums IPv6 (RFC 4443).
func writeEcho(message []byte, echo icmp.Type, identifier uint16, sequence uint16) {
	clear(message)
	message[0] = echoTypeOf(echo)
	binary.BigEndian.PutUint16(message[4:6], identifier)
	binary.BigEndian.PutUint16(message[6:8], sequence)

	if _, six := echo.(ipv6.ICMPType); six {
		return
	}
	binary.BigEndian.PutUint16(message[2:4], onesComplementSum(message))
}

func echoTypeOf(echo icmp.Type) byte {
	switch typed := echo.(type) {
	case ipv6.ICMPType:
		return byte(typed)
	case ipv4.ICMPType:
		return byte(typed)
	}
	return 0
}

// onesComplementSum is the internet checksum of RFC 1071 over a message whose
// own checksum field is still zero.
func onesComplementSum(message []byte) uint16 {
	sum := uint32(0)
	index := 0
	for ; index+1 < len(message); index += 2 {
		sum += uint32(message[index])<<8 | uint32(message[index+1])
	}
	if index < len(message) {
		sum += uint32(message[index]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// sessionBytes is what crossed the tunnel besides cover. The adapter counts
// packets as written, as cover does, so the subtraction is exact. Engine counters
// include overhead and would read as traffic.
func (c *coverSession) sessionBytes() uint64 {
	counters, err := c.adapter.Counters()
	if err != nil {
		return 0
	}
	crossed := counters.ReceivedBytes + counters.SentBytes
	own := c.baseline + c.Bytes()
	if crossed <= own {
		return 0
	}
	return crossed - own
}

func (c *coverSession) header() int {
	if c.source.Is6() {
		return coverHeaderV6
	}
	return coverHeaderV4
}

func (c *coverSession) protocol() int {
	if c.source.Is6() {
		return ipv6.ICMPTypeEchoReply.Protocol()
	}
	return ipv4.ICMPTypeEchoReply.Protocol()
}

func (c *coverSession) echoType() icmp.Type {
	if c.source.Is6() {
		return ipv6.ICMPTypeEchoRequest
	}
	return ipv4.ICMPTypeEcho
}

// icmpBody strips an IPv4 header when present: a raw IPv4 socket returns the whole
// datagram on Windows, and no ICMP message starts with an IPv4 header's nibble.
func icmpBody(packet []byte) []byte {
	if len(packet) < coverHeaderV4 || packet[0]>>4 != 4 {
		return packet
	}
	length := int(packet[0]&0x0f) * 4
	if length < coverHeaderV4 || len(packet) <= length {
		return packet
	}
	return packet[length:]
}

func isTimeout(err error) bool {
	timeout, ok := err.(net.Error)
	return ok && timeout.Timeout()
}
