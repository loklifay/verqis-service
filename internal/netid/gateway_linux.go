package netid

import (
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"verqis-service/internal/logging"
)

// The kernel sends three solicitations a second apart before it gives a neighbour up.
const (
	neighbourWait = 3 * time.Second
	neighbourPoll = 100 * time.Millisecond
)

// gatewayMAC asks the neighbour itself where the kernel does not hold it.
func gatewayMAC(index uint64, gateway netip.Addr) string {
	family := unix.AF_INET
	if gateway.Is6() {
		family = unix.AF_INET6
	}
	if address := neighbour(int(index), family, gateway); address != "" {
		return address
	}
	if err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex: int(index), Family: family, Flags: netlink.NTF_USE, IP: net.IP(gateway.AsSlice()),
	}); err != nil {
		logging.Printf("network: the router could not be asked its hardware address: %v", err)
		return ""
	}
	for deadline := time.Now().Add(neighbourWait); time.Now().Before(deadline); {
		time.Sleep(neighbourPoll)
		if address := neighbour(int(index), family, gateway); address != "" {
			return address
		}
	}
	logging.Printf("network: the router did not name its hardware address")
	return ""
}

func neighbour(index, family int, gateway netip.Addr) string {
	neighbours, err := netlink.NeighList(index, family)
	if err != nil {
		return ""
	}
	for _, entry := range neighbours {
		address, ok := netip.AddrFromSlice(entry.IP)
		if ok && address.Unmap() == gateway && entry.State&(unix.NUD_FAILED|unix.NUD_INCOMPLETE) == 0 {
			return hardwareAddress(entry.HardwareAddr)
		}
	}
	return ""
}
