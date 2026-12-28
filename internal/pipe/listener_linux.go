// Package pipe is the local socket between the unprivileged application and the
// service.
package pipe

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"

	"verqis-service/internal/logging"
)

// SocketPath is what the client dials. systemd creates its directory as the
// unit's RuntimeDirectory.
const SocketPath = "/run/verqis/service.sock"

var ErrInUse = errors.New("another copy of the service is listening")

func Listen() (net.Listener, error) {
	return listen(SocketPath, readHumanRange("/etc/login.defs"))
}

// listen takes the path so a test can open a socket of its own. The file is
// open to everyone: who may stay connected is decided per peer on accept.
func listen(path string, people uidRange) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	// A socket file left by an ended process is stale, one that answers belongs to a live copy.
	if probe, err := net.Dial("unix", path); err == nil {
		probe.Close()
		return nil, ErrInUse
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		listener.Close()
		return nil, err
	}
	return &peerListener{UnixListener: listener, people: people}, nil
}

// peerListener lets root and the accounts of people through, as the pipe on
// Windows admits interactive users: a system daemon has no business raising a
// tunnel.
type peerListener struct {
	*net.UnixListener
	people uidRange
}

func (l *peerListener) Accept() (net.Conn, error) {
	for {
		connection, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		uid, err := peerUID(connection)
		if err == nil && (uid == 0 || l.people.holds(uid)) {
			return connection, nil
		}
		if err != nil {
			logging.Printf("a caller was turned away unnamed: %v", err)
		} else {
			logging.Printf("a caller was turned away: account %d is not a person's", uid)
		}
		connection.Close()
	}
}

// uidRange is where the accounts of people are numbered.
type uidRange struct{ low, high uint32 }

func (r uidRange) holds(uid uint32) bool { return uid >= r.low && uid <= r.high }

func (r uidRange) String() string { return fmt.Sprintf("%d..%d", r.low, r.high) }
