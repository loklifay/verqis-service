package tcptable

import (
	"encoding/binary"
	"errors"
	"iter"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modiphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modiphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modiphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	// TCP_TABLE_OWNER_PID_LISTENER, TCP_TABLE_OWNER_PID_CONNECTIONS and UDP_TABLE_OWNER_PID.
	tcpListeners   = 3
	tcpConnections = 4
	udpSockets     = 1

	// MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID.
	rowSize4 = 24
	rowSize6 = 56

	// MIB_TCP_STATE values that carry no stream any more.
	stateClosed    = 1
	stateTimeWait  = 11
	stateDeleteTCB = 12
)

// Listeners yields the port and the process of every TCP listener of [family].
func Listeners(family uint32) (iter.Seq2[uint16, uint32], error) {
	table, err := fetch(procGetExtendedTcpTable, family, tcpListeners)
	if family == windows.AF_INET6 {
		return owners(table, rowSize6, 20, 52), err
	}
	return owners(table, rowSize4, 8, 20), err
}

// Datagrams yields the port and the process of every UDP socket of [family].
func Datagrams(family uint32) (iter.Seq2[uint16, uint32], error) {
	// MIB_UDPROW_OWNER_PID and MIB_UDP6ROW_OWNER_PID.
	table, err := fetch(procGetExtendedUdpTable, family, udpSockets)
	if family == windows.AF_INET6 {
		return owners(table, 28, 20, 24), err
	}
	return owners(table, 12, 4, 8), err
}

// owners reads rows after a count. A port sits in network order in the low half
// of its DWORD.
func owners(table []byte, rowSize, portAt, processAt int) iter.Seq2[uint16, uint32] {
	return func(yield func(uint16, uint32) bool) {
		if len(table) < 4 {
			return
		}
		for index := range int(binary.LittleEndian.Uint32(table)) {
			row := 4 + index*rowSize
			if row+rowSize > len(table) {
				return
			}
			if !yield(binary.BigEndian.Uint16(table[row+portAt:]), binary.LittleEndian.Uint32(table[row+processAt:])) {
				return
			}
		}
	}
}

func fetch(table *windows.LazyProc, family, class uint32) ([]byte, error) {
	size := uint32(4096)
	for range 4 {
		buffer := make([]byte, size)
		status, _, _ := table.Call(
			uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(family),
			uintptr(class),
			0,
		)
		switch windows.Errno(status) {
		case windows.ERROR_SUCCESS:
			return buffer[:size], nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			continue
		default:
			return nil, windows.Errno(status)
		}
	}
	return nil, errors.New("the table kept outgrowing its buffer")
}

func peers() (map[netip.Addr]struct{}, error) {
	found := map[netip.Addr]struct{}{}
	var errs []error
	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		table, err := fetch(procGetExtendedTcpTable, family, tcpConnections)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		addPeers(found, table, family)
	}
	if len(errs) == 2 {
		return nil, errors.Join(errs...)
	}
	return found, nil
}

func addPeers(found map[netip.Addr]struct{}, table []byte, family uint32) {
	if len(table) < 4 {
		return
	}
	count := int(binary.LittleEndian.Uint32(table))
	rowSize, stateAt, remoteAt, remoteSize := rowSize4, 0, 12, 4
	if family == windows.AF_INET6 {
		rowSize, stateAt, remoteAt, remoteSize = rowSize6, 48, 24, 16
	}
	for index := range count {
		row := 4 + index*rowSize
		if row+rowSize > len(table) {
			return
		}
		switch binary.LittleEndian.Uint32(table[row+stateAt:]) {
		case stateClosed, stateTimeWait, stateDeleteTCB:
			continue
		}
		if remote, ok := netip.AddrFromSlice(table[row+remoteAt : row+remoteAt+remoteSize]); ok {
			found[remote.Unmap()] = struct{}{}
		}
	}
}
