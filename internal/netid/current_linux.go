package netid

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/vishvananda/netlink"
)

// sysClassNet is a variable so a test can describe interfaces of its own.
var sysClassNet = "/sys/class/net"

// ssidOn names a Wi-Fi network and leaves the others unnamed, as on Windows: an
// interface name says nothing a person would recognise.
func ssidOn(index uint64) string { return ssidOf(int(index)) }

func interfaceLink(index uint64) (Link, bool) {
	link, err := netlink.LinkByIndex(int(index))
	if err != nil {
		return Link{}, false
	}
	attributes := link.Attrs()
	return linkOf(attributes.Name, link.Type(), attributes.EncapType)
}

// linkOf rejects loopback and virtual devices, another VPN's included. A raw-IP modem
// is headerless too, so it is told apart before a headerless device is taken for a tunnel.
func linkOf(name, kind, encapsulation string) (Link, bool) {
	if encapsulation == "loopback" || kind == "tun" || kind == "wireguard" ||
		kind == "bridge" || kind == "veth" || kind == "dummy" {
		return Link{}, false
	}
	if _, err := os.Stat(filepath.Join(sysClassNet, name, "wireless")); err == nil {
		return Link{Transport: TransportWiFi}, true
	}
	if kind == "wwan" || strings.HasPrefix(name, "ww") {
		return Link{Transport: TransportCellular}, true
	}
	if encapsulation == "none" {
		return Link{}, false
	}
	switch encapsulation {
	case "ether":
		return Link{Transport: TransportEthernet}, true
	case "ppp":
		return Link{Transport: TransportOther, PointToPoint: true}, true
	}
	return Link{Transport: TransportOther}, true
}
