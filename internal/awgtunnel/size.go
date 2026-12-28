package awgtunnel

import "net/netip"

// ServerMTU is what awg-quick gives the server's interface. Nothing wider comes back from it.
const ServerMTU = 1420

const (
	ipv4Header      = 20
	ipv6Header      = 40
	udpHeader       = 8
	transportHeader = 16
	authTag         = 16

	minimumMTUv4 = 576
	minimumMTUv6 = 1280
)

// PacketCost is what a packet of the tunnel gains on its way to [server]: the outer
// headers, the tag and the junk of S4. An unknown server costs as much as an IPv6 one.
func PacketCost(server netip.Addr, transportJunk uint16) int {
	outer := ipv6Header
	if server.Unmap().Is4() {
		outer = ipv4Header
	}
	return outer + udpHeader + transportHeader + authTag + int(transportJunk)
}

// SessionMTU is the size [uplink] leaves to a session whose packets cost [cost].
func SessionMTU(uplink, cost int, ipv6 bool) int {
	floor := minimumMTUv4
	if ipv6 {
		floor = minimumMTUv6
	}
	return min(max(uplink-cost, floor), ServerMTU)
}
