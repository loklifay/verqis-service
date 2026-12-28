package apptraffic

import (
	"encoding/binary"
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	"verqis-service/internal/bpf"
	"verqis-service/internal/logging"
)

const entrancesEntries = 1 << 12

// entrances mirrors the ports of this process into a map the counting programs
// read. A program sends through one of them to the network, and the service
// itself has no row.
type entrances struct {
	ports      int
	held       map[uint16]struct{}
	saidFailed bool
}

func newEntrances() (*entrances, error) {
	ports, err := bpf.CreateMap(unix.BPF_MAP_TYPE_HASH, 2, 1, entrancesEntries)
	if err != nil {
		return nil, err
	}
	return &entrances{ports: ports, held: map[uint16]struct{}{}}, nil
}

func (e *entrances) refresh() {
	ports, err := ownPorts()
	if err != nil {
		if !e.saidFailed {
			e.saidFailed = true
			logging.Printf("app traffic: the ports of the service could not be read: %v", err)
		}
		return
	}
	for port := range ports {
		if _, known := e.held[port]; !known && bpf.Update(e.ports, portKey(port), []byte{1}, unix.BPF_ANY) == nil {
			e.held[port] = struct{}{}
		}
	}
	for port := range e.held {
		if _, open := ports[port]; !open {
			_ = bpf.Delete(e.ports, portKey(port))
			delete(e.held, port)
		}
	}
}

// portKey is the port as a packet carries it.
func portKey(port uint16) []byte {
	return binary.BigEndian.AppendUint16(nil, port)
}

// ownPorts are the TCP ports this process listens on and the ports of its UDP
// sockets. The descriptors are asked directly, a dump would list the machine's.
func ownPorts() (map[uint16]struct{}, error) {
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return nil, err
	}
	ports := map[uint16]struct{}{}
	for _, file := range files {
		descriptor, err := strconv.Atoi(file.Name())
		if err != nil {
			continue
		}
		if port := entrancePort(descriptor); port != 0 {
			ports[port] = struct{}{}
		}
	}
	return ports, nil
}

// entrancePort answers zero for a descriptor that is no socket, or one no
// program can send to.
func entrancePort(descriptor int) uint16 {
	kind, err := unix.GetsockoptInt(descriptor, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil {
		return 0
	}
	switch kind {
	case unix.SOCK_STREAM:
		if listening, err := unix.GetsockoptInt(descriptor, unix.SOL_SOCKET, unix.SO_ACCEPTCONN); err != nil || listening == 0 {
			return 0
		}
	case unix.SOCK_DGRAM:
	default:
		return 0
	}
	address, err := unix.Getsockname(descriptor)
	if err != nil {
		return 0
	}
	switch address := address.(type) {
	case *unix.SockaddrInet4:
		return uint16(address.Port)
	case *unix.SockaddrInet6:
		return uint16(address.Port)
	}
	return 0
}
