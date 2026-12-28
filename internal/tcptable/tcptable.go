// Package tcptable reads the machine's TCP connections from the system table,
// and on Windows which process holds which port.
package tcptable

import "net/netip"

// Peers answers the remote addresses of the connections still carrying or
// closing a stream: a listener and a connection in TIME_WAIT name none.
func Peers() (map[netip.Addr]struct{}, error) {
	return peers()
}
