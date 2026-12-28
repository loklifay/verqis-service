package netid

import (
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// From linux/nl80211.h.
const (
	nl80211CommandGetInterface = 5
	nl80211AttributeInterface  = 3
	nl80211AttributeSSID       = 52
)

// ssidOf asks cfg80211 itself, so the name is there under NetworkManager, iwd
// and a bare wpa_supplicant alike.
func ssidOf(index int) string {
	family, err := netlink.GenlFamilyGet("nl80211")
	if err != nil {
		return ""
	}
	request := nl.NewNetlinkRequest(int(family.ID), unix.NLM_F_REQUEST)
	request.AddData(&nl.Genlmsg{Command: nl80211CommandGetInterface, Version: 1})
	request.AddData(nl.NewRtAttr(nl80211AttributeInterface, nl.Uint32Attr(uint32(index))))
	messages, err := request.Execute(unix.NETLINK_GENERIC, 0)
	if err != nil || len(messages) != 1 {
		return ""
	}
	return ssidOfInterface(messages[0])
}

// ssidOfInterface reads a GET_INTERFACE answer. A station that is not
// associated carries no SSID.
func ssidOfInterface(message []byte) string {
	if len(message) < nl.SizeofGenlmsg {
		return ""
	}
	attributes, err := nl.ParseRouteAttr(message[nl.SizeofGenlmsg:])
	if err != nil {
		return ""
	}
	for _, attribute := range attributes {
		if attribute.Attr.Type == nl80211AttributeSSID {
			return ssidName(attribute.Value)
		}
	}
	return ""
}
