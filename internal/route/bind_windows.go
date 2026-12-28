package route

import (
	"syscall"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// IP_UNICAST_IF takes the IPv4 index in network byte order, the IPv6 one in
// host order.
const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// BindControl pins dialled sockets to interface [index]. Under the strong host
// model the socket then routes via that interface alone, which rules out
// loopback destinations. Zero pins nothing.
func BindControl(index uint32) func(network, address string, connection syscall.RawConn) error {
	return func(_, _ string, connection syscall.RawConn) error {
		if index == 0 {
			return nil
		}
		var failure error
		err := connection.Control(func(handle uintptr) {
			socket := windows.Handle(handle)
			v4 := windows.SetsockoptInt(
				socket, windows.IPPROTO_IP, ipUnicastIf, int(networkOrder(index)),
			)
			v6 := windows.SetsockoptInt(
				socket, windows.IPPROTO_IPV6, ipv6UnicastIf, int(index),
			)
			// Each family's socket rejects the other's option, only both failing is an error.
			if v4 != nil && v6 != nil {
				failure = v4
			}
		})
		if err != nil {
			return err
		}
		return failure
	}
}

// TunnelControl is nil: the DNS guard knows this process by its path, wherever
// its sockets go.
func TunnelControl() func(network, address string, connection syscall.RawConn) error {
	return nil
}

// InTunnelControl pins dialled sockets to the tunnel adapter [luid], so a question meant
// for the server never leaves by the local network. A destination no tunnel route covers is unreachable.
func InTunnelControl(luid uint64) (func(network, address string, connection syscall.RawConn) error, error) {
	row, err := winipcfg.LUID(luid).Interface()
	if err != nil {
		return nil, err
	}
	return BindControl(row.InterfaceIndex), nil
}

func networkOrder(index uint32) uint32 {
	return index<<24 | (index&0xff00)<<8 | (index>>8)&0xff00 | index>>24
}
