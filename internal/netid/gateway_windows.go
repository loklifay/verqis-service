package netid

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"verqis-service/internal/logging"
)

var procResolveIPNetEntry2 = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("ResolveIpNetEntry2")

// neighbourRow is MIB_IPNET_ROW2.
type neighbourRow struct {
	address               winipcfg.RawSockaddrInet
	interfaceIndex        uint32
	interfaceLUID         winipcfg.LUID
	physicalAddress       [32]byte
	physicalAddressLength uint32
	state                 int32
	flags                 uint32
	reachability          uint32
}

// gatewayMAC asks the neighbour itself where the cache does not hold it. The system
// gives up after its own ARP retries, about three seconds.
func gatewayMAC(luid uint64, gateway netip.Addr) string {
	row := neighbourRow{interfaceLUID: winipcfg.LUID(luid)}
	if err := row.address.SetAddr(gateway); err != nil {
		return ""
	}
	if code, _, _ := procResolveIPNetEntry2.Call(uintptr(unsafe.Pointer(&row)), 0); code != 0 {
		logging.Printf("network: the router did not name its hardware address: %v", windows.Errno(code))
		return ""
	}
	return hardwareAddress(row.physicalAddress[:min(int(row.physicalAddressLength), len(row.physicalAddress))])
}
