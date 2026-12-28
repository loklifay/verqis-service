package netid

import (
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func ssidOn(luid uint64) string {
	row, err := winipcfg.LUID(luid).Interface()
	if err != nil {
		return ""
	}
	return ssidOf(row.InterfaceGUID)
}

func interfaceLink(luid uint64) (Link, bool) {
	row, err := winipcfg.LUID(luid).Interface()
	if err != nil {
		return Link{}, false
	}
	return linkOf(row.Type)
}

// linkOf rejects loopback and the virtual adapters of tunnels and hypervisors,
// another VPN's included.
func linkOf(kind winipcfg.IfType) (Link, bool) {
	switch kind {
	case winipcfg.IfTypeIEEE80211:
		return Link{Transport: TransportWiFi}, true
	case winipcfg.IfTypeEthernetCSMACD:
		return Link{Transport: TransportEthernet}, true
	case winipcfg.IfTypeWwanpp, winipcfg.IfTypeWwanpp2:
		return Link{Transport: TransportCellular}, true
	case winipcfg.IfTypePPP:
		return Link{Transport: TransportOther, PointToPoint: true}, true
	case winipcfg.IfTypeSoftwareLoopback, winipcfg.IfTypeTunnel, winipcfg.IfTypePropVirtual:
		return Link{}, false
	default:
		return Link{Transport: TransportOther}, true
	}
}
