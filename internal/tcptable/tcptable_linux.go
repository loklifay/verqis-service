package tcptable

import (
	"errors"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// dumpAttempts bounds the retries of a dump the kernel marked interrupted.
const dumpAttempts = 3

func peers() (map[netip.Addr]struct{}, error) {
	found := map[netip.Addr]struct{}{}
	var errs []error
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		sockets, err := dump(family)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, socket := range sockets {
			switch socket.State {
			case unix.BPF_TCP_LISTEN, unix.BPF_TCP_TIME_WAIT, unix.BPF_TCP_CLOSE:
				continue
			}
			if remote, ok := netip.AddrFromSlice(socket.ID.Destination); ok {
				found[remote.Unmap()] = struct{}{}
			}
		}
	}
	if len(errs) == 2 {
		return nil, errors.Join(errs...)
	}
	return found, nil
}

// dump takes a dump the table changed under as missing a connection, and asks again.
func dump(family uint8) ([]*netlink.Socket, error) {
	for attempt := 1; ; attempt++ {
		sockets, err := netlink.SocketDiagTCP(family)
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			return sockets, err
		}
		if attempt == dumpAttempts {
			return sockets, nil
		}
	}
}
