package netid

import (
	"testing"

	"github.com/vishvananda/netlink/nl"
)

func interfaceAnswer(attributes ...*nl.RtAttr) []byte {
	message := (&nl.Genlmsg{Command: nl80211CommandGetInterface, Version: 1}).Serialize()
	for _, attribute := range attributes {
		message = append(message, attribute.Serialize()...)
	}
	return message
}

func TestTheSSIDIsReadFromTheInterfaceAnswer(t *testing.T) {
	answer := interfaceAnswer(
		nl.NewRtAttr(nl80211AttributeInterface, nl.Uint32Attr(3)),
		nl.NewRtAttr(nl80211AttributeSSID, []byte("Home network")),
	)

	if name := ssidOfInterface(answer); name != "Home network" {
		t.Errorf("name = %q, want %q", name, "Home network")
	}
}

func TestAStationNotAssociatedHasNoName(t *testing.T) {
	answer := interfaceAnswer(nl.NewRtAttr(nl80211AttributeInterface, nl.Uint32Attr(3)))

	if name := ssidOfInterface(answer); name != "" {
		t.Errorf("name = %q, want none", name)
	}
}

func TestAnSSIDThatIsNotTextIsDropped(t *testing.T) {
	answer := interfaceAnswer(nl.NewRtAttr(nl80211AttributeSSID, []byte{0xff, 0xfe, 0xfd}))

	if name := ssidOfInterface(answer); name != "" {
		t.Errorf("name = %q, want none", name)
	}
}

func TestATornAnswerHasNoName(t *testing.T) {
	if name := ssidOfInterface([]byte{nl80211CommandGetInterface}); name != "" {
		t.Errorf("name = %q, want none", name)
	}
}
