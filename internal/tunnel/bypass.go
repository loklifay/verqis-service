package tunnel

import (
	"net/netip"

	"verqis-service/internal/route"
)

// linkSample is one reading of what an estimate of the traffic past the tunnel
// is made from: the interface the session leaves by, the tunnel adapter, and
// what the engine counted on its datagrams.
type linkSample struct {
	link     uint32
	physical route.Counters
	tunnel   route.Counters

	// Engine counters before cover is taken out, as cover crosses the link too.
	engineReceived uint64
	engineSent     uint64

	ipv6 bool
}

// datagramOverhead is what a datagram of the tunnel weighs on the link beyond
// what the engine counts: IP, UDP and an Ethernet header. Padding is not
// counted in, so the estimate errs past the tunnel by a few bytes a packet.
func datagramOverhead(ipv6 bool) uint64 {
	const ethernet, udp = 14, 8
	if ipv6 {
		return ethernet + udp + 40
	}
	return ethernet + udp + 20
}

// bypassMeter estimates what a session left past the tunnel: the physical link
// less the tunnel's own datagrams on it. A change of link or endpoint family, or
// a counter that went back, starts a new stretch. The total only grows.
type bypassMeter struct {
	started  bool
	from     linkSample
	last     linkSample
	settled  [2]uint64
	stretch  [2]uint64
	reported [2]uint64
}

func (m *bypassMeter) add(sample linkSample) (received, sent uint64) {
	if !m.started || sample.link != m.last.link || sample.ipv6 != m.last.ipv6 || wentBack(m.last, sample) {
		m.settled[0] += m.stretch[0]
		m.settled[1] += m.stretch[1]
		m.stretch = [2]uint64{}
		m.from = sample
		m.started = true
	}
	overhead := datagramOverhead(sample.ipv6)
	m.stretch[0] = leftOver(
		sample.physical.ReceivedBytes-m.from.physical.ReceivedBytes,
		sample.engineReceived-m.from.engineReceived+
			(sample.tunnel.ReceivedPackets-m.from.tunnel.ReceivedPackets)*overhead,
	)
	m.stretch[1] = leftOver(
		sample.physical.SentBytes-m.from.physical.SentBytes,
		sample.engineSent-m.from.engineSent+
			(sample.tunnel.SentPackets-m.from.tunnel.SentPackets)*overhead,
	)
	m.last = sample
	for index := range m.reported {
		m.reported[index] = max(m.reported[index], m.settled[index]+m.stretch[index])
	}
	return m.reported[0], m.reported[1]
}

func wentBack(from, to linkSample) bool {
	return to.physical.ReceivedBytes < from.physical.ReceivedBytes ||
		to.physical.SentBytes < from.physical.SentBytes ||
		to.tunnel.ReceivedPackets < from.tunnel.ReceivedPackets ||
		to.tunnel.SentPackets < from.tunnel.SentPackets ||
		to.engineReceived < from.engineReceived ||
		to.engineSent < from.engineSent
}

func leftOver(link, tunnel uint64) uint64 {
	if tunnel >= link {
		return 0
	}
	return link - tunnel
}

// measureBypass adds the estimate to [statistics]. It stays zero until the
// endpoint and both interfaces can be read, without asking a route where they cannot.
func measureBypass(meter *bypassMeter, statistics *Statistics, tunnel uint64) {
	endpoint := statistics.Endpoint.Addr()
	if !route.ReadsInterfaceCounters || !endpoint.IsValid() || tunnel == 0 {
		return
	}
	sample, ok := readLink(tunnel, endpoint.Unmap())
	if !ok {
		return
	}
	sample.engineReceived = statistics.ReceivedBytes
	sample.engineSent = statistics.SentBytes
	statistics.BypassReceivedBytes, statistics.BypassSentBytes = meter.add(sample)
}

// readLink is where a test counts the readings.
var readLink = readLinkSample

// readLinkSample reads the interface that reaches [endpoint] and the tunnel
// adapter [tunnel].
func readLinkSample(tunnel uint64, endpoint netip.Addr) (linkSample, bool) {
	index, err := route.InterfaceIndexFor(endpoint)
	if err != nil {
		return linkSample{}, false
	}
	physical, err := route.IndexCounters(index)
	if err != nil {
		return linkSample{}, false
	}
	adapter, err := route.LUIDCounters(tunnel)
	if err != nil {
		return linkSample{}, false
	}
	return linkSample{
		link:     index,
		physical: physical,
		tunnel:   adapter,
		ipv6:     endpoint.Is6(),
	}, true
}
