package route

import (
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// netbiosDisabled is the value `NetbiosOptions` takes for «NetBIOS over TCP/IP
// off». Zero, what a new adapter gets, turns it on for one with static addresses.
const netbiosDisabled = 2

// DisableNetBIOS turns NetBIOS off on the tunnel adapter, where a short-name
// lookup would only wait out a query. Written under the adapter GUID, so it
// survives a rebind.
func DisableNetBIOS(luid uint64) error {
	guid, err := winipcfg.LUID(luid).GUID()
	if err != nil {
		return err
	}
	key, _, err := registry.CreateKey(
		registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_`+guid.String(),
		registry.SET_VALUE,
	)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetDWordValue("NetbiosOptions", netbiosDisabled)
}
