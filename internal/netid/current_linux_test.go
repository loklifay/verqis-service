package netid

import "testing"

func TestADeviceIsTheLinkItsEncapsulationSays(t *testing.T) {
	previous := sysClassNet
	sysClassNet = t.TempDir()
	t.Cleanup(func() { sysClassNet = previous })
	for name, test := range map[string]struct {
		device, kind, encapsulation string
		want                        Link
		carries                     bool
	}{
		"Ethernet":                 {"eth0", "device", "ether", Link{Transport: TransportEthernet}, true},
		"PPPoE":                    {"ppp0", "ppp", "ppp", Link{Transport: TransportOther, PointToPoint: true}, true},
		"a tunnel":                 {"tun0", "tun", "none", Link{}, false},
		"a raw-IP modem":           {"wwan0", "device", "none", Link{Transport: TransportCellular}, true},
		"a headerless tunnel":      {"gpd0", "ipip", "none", Link{}, false},
		"WireGuard named like one": {"ww0", "wireguard", "none", Link{}, false},
	} {
		if link, carries := linkOf(test.device, test.kind, test.encapsulation); link != test.want || carries != test.carries {
			t.Errorf("%s: %+v carrying %v, want %+v carrying %v", name, link, carries, test.want, test.carries)
		}
	}
}
