package pipe

import (
	"errors"
	"net"
)

// ErrNotTheService is a socket at the service's path that root does not hold:
// the file a stopped service left may be anyone's.
var ErrNotTheService = errors.New("the socket is not held by the service")

// Dial connects to the service and refuses a peer that is not root. A local
// socket answers or refuses at once, so there is nothing to wait for.
func Dial() (*net.UnixConn, error) {
	return dial(SocketPath)
}

func dial(path string) (*net.UnixConn, error) {
	connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	uid, err := peerUID(connection)
	if err == nil && uid != 0 {
		err = ErrNotTheService
	}
	if err != nil {
		connection.Close()
		return nil, err
	}
	return connection, nil
}
