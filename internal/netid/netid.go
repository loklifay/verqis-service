// Package netid identifies the network the machine stands in by a fingerprint of
// transport, subnet and gateway, as the Android client does. The name is a caption.
package netid

import (
	"bytes"
	"net"
	"net/netip"
	"unicode/utf8"
)

// Transport is how a network is carried, spelled as the client's NetworkTransport.
// The wire and Wi-Fi of one office can share a subnet and are still two networks.
type Transport string

const (
	TransportWiFi     Transport = "wifi"
	TransportEthernet Transport = "ethernet"
	TransportCellular Transport = "cellular"
	TransportOther    Transport = "other"
)

// Known is false for a transport this build does not know, so entries from a newer
// client are dropped.
func (t Transport) Known() bool {
	switch t {
	case TransportWiFi, TransportEthernet, TransportCellular, TransportOther:
		return true
	default:
		return false
	}
}

// Fingerprint tells one network from another, cellular carries no addresses. The
// JSON is the client's, so lists travel between platforms.
type Fingerprint struct {
	Transport Transport `json:"transport"`

	// Subnet is the network address with its prefix, not the interface address,
	// which a new DHCP lease changes.
	Subnet string `json:"subnet,omitempty"`

	Gateway string `json:"gateway,omitempty"`
}

// Link is how an interface carries a network. A point-to-point link such as PPP is
// handed another address on every dial and has no subnet to remember.
type Link struct {
	Transport    Transport
	PointToPoint bool
}

// fingerprint is [Of], or the transport alone on a point-to-point link, as on cellular.
func (l Link) fingerprint(addresses []netip.Prefix, gateway netip.Addr) Fingerprint {
	if l.PointToPoint {
		return Fingerprint{Transport: l.Transport}
	}
	return Of(l.Transport, addresses, gateway)
}

// Known is false for the zero value, answered when nothing identifies the network.
func (f Fingerprint) Known() bool { return f.Transport.Known() }

func (f Fingerprint) String() string {
	if !f.Known() {
		return "no network"
	}
	subnet, gateway := f.Subnet, f.Gateway
	if subnet == "" {
		subnet = "-"
	}
	if gateway == "" {
		gateway = "-"
	}
	return string(f.Transport) + "/" + subnet + "/" + gateway
}

// Network is a fingerprint and its name, flat in JSON as the Android channel
// sends it.
type Network struct {
	Fingerprint
	Name string `json:"name,omitempty"`

	// GatewayMAC tells two networks of one fingerprint apart. Empty where the router has
	// no hardware address or did not name it, and never in the log.
	GatewayMAC string `json:"gatewayMac,omitempty"`
}

// hardwareAddress drops an address of another length and the zero one.
func hardwareAddress(octets []byte) string {
	if len(octets) != 6 || bytes.Equal(octets, make([]byte, 6)) {
		return ""
	}
	return net.HardwareAddr(octets).String()
}

// ssidMaxLength is the 32 octets 802.11 allows a network name.
const ssidMaxLength = 32

// ssidName keeps a UTF-8 SSID and drops anything else rather than mangling it.
func ssidName(octets []byte) string {
	if len(octets) == 0 || len(octets) > ssidMaxLength || !utf8.Valid(octets) {
		return ""
	}
	return string(octets)
}

// Of computes the fingerprint the same way the Android side does, or the zero value
// for an interface with no usable address.
func Of(transport Transport, addresses []netip.Prefix, gateway netip.Addr) Fingerprint {
	if transport == TransportCellular {
		return Fingerprint{Transport: transport}
	}
	address, ok := recognising(addresses)
	if !ok {
		return Fingerprint{}
	}
	fingerprint := Fingerprint{
		Transport: transport,
		Subnet:    address.Masked().String(),
	}
	if gateway.IsValid() && !gateway.IsUnspecified() &&
		gateway.Is4() == address.Addr().Is4() {
		fingerprint.Gateway = gateway.String()
	}
	return fingerprint
}

// recognising picks the first routable IPv4 address, else the first routable
// address of the other family.
func recognising(addresses []netip.Prefix) (netip.Prefix, bool) {
	for _, address := range addresses {
		if address.Addr().Is4() && !address.Addr().IsLoopback() {
			return address, true
		}
	}
	for _, address := range addresses {
		addr := address.Addr()
		if !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
			return address, true
		}
	}
	return netip.Prefix{}, false
}
