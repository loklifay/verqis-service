package pipe

import (
	"bufio"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// ErrNotAPipe is returned for a stream that is not a socket connection, such as
// the buffers tests hand the RPC server.
var ErrNotAPipe = errors.New("the caller is not on the socket")

func Elevated(stream any) (bool, error) {
	connection, ok := stream.(syscall.Conn)
	if !ok {
		return false, ErrNotAPipe
	}
	uid, err := peerUID(connection)
	return uid == 0, err
}

// User is the caller's uid, which tells apart people signed in to one machine.
func User(stream any) (string, error) {
	connection, ok := stream.(syscall.Conn)
	if !ok {
		return "", ErrNotAPipe
	}
	uid, err := peerUID(connection)
	if err != nil {
		return "", err
	}
	return strconv.FormatUint(uint64(uid), 10), nil
}

// peerUID is the account the kernel recorded when the caller connected, which a
// process cannot choose.
func peerUID(connection syscall.Conn) (uint32, error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return 0, err
	}
	var credentials *unix.Ucred
	var lookup error
	if err := raw.Control(func(fd uintptr) {
		credentials, lookup = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if lookup != nil {
		return 0, lookup
	}
	return credentials.Uid, nil
}

// The defaults of login.defs, which most distributions keep.
const (
	defaultUIDMin = 1000
	defaultUIDMax = 60000
)

// readHumanRange reads UID_MIN and UID_MAX, falling back to the defaults for a
// file that is missing or says nothing.
func readHumanRange(path string) uidRange {
	people := uidRange{low: defaultUIDMin, high: defaultUIDMax}
	file, err := os.Open(path)
	if err != nil {
		return people
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 {
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "UID_MIN":
			people.low = uint32(value)
		case "UID_MAX":
			people.high = uint32(value)
		}
	}
	return people
}
