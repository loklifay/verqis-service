package netid

import (
	"testing"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func TestAnAdapterIsTheLinkItsTypeSays(t *testing.T) {
	for name, test := range map[string]struct {
		kind    winipcfg.IfType
		want    Link
		carries bool
	}{
		"Wi-Fi":    {winipcfg.IfTypeIEEE80211, Link{Transport: TransportWiFi}, true},
		"Ethernet": {winipcfg.IfTypeEthernetCSMACD, Link{Transport: TransportEthernet}, true},
		"WWAN":     {winipcfg.IfTypeWwanpp, Link{Transport: TransportCellular}, true},
		"PPPoE":    {winipcfg.IfTypePPP, Link{Transport: TransportOther, PointToPoint: true}, true},
		"a tunnel": {winipcfg.IfTypePropVirtual, Link{}, false},
	} {
		if link, carries := linkOf(test.kind); link != test.want || carries != test.carries {
			t.Errorf("%s: %+v carrying %v, want %+v carrying %v", name, link, carries, test.want, test.carries)
		}
	}
}
