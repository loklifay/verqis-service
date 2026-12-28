package route

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// BindControl marks dialled sockets so they keep to the main table, past the tunnel.
// [index] only says that they should, the main table knows which interface leaves.
// Zero, no way past it, leaves them to the tunnel with [TunnelMark].
func BindControl(index uint32) func(network, address string, connection syscall.RawConn) error {
	return func(_, _ string, connection syscall.RawConn) error {
		if index == 0 {
			return markWith(connection, TunnelMark)
		}
		return MarkSocket(connection)
	}
}

// InTunnelControl binds dialled sockets to the tunnel device [luid], its index here, so a
// question meant for the server never leaves by the local network. [TunnelMark] lets it by the DNS guard.
func InTunnelControl(luid uint64) (func(network, address string, connection syscall.RawConn) error, error) {
	index := int(luid)
	return func(_, _ string, connection syscall.RawConn) error {
		if err := markWith(connection, TunnelMark); err != nil {
			return err
		}
		var failure error
		err := connection.Control(func(descriptor uintptr) {
			failure = unix.SetsockoptInt(int(descriptor), unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, index)
		})
		if err != nil {
			return err
		}
		return failure
	}, nil
}

// TunnelControl gives dialled sockets [TunnelMark]: they go wherever the
// tables send them, the tunnel for the config's servers.
func TunnelControl() func(network, address string, connection syscall.RawConn) error {
	return func(_, _ string, connection syscall.RawConn) error {
		return markWith(connection, TunnelMark)
	}
}

func MarkSocket(connection syscall.RawConn) error { return markWith(connection, Mark) }

func markWith(connection syscall.RawConn, mark int) error {
	var failure error
	err := connection.Control(func(descriptor uintptr) {
		failure = unix.SetsockoptInt(int(descriptor), unix.SOL_SOCKET, unix.SO_MARK, mark)
	})
	if err != nil {
		return err
	}
	return failure
}
