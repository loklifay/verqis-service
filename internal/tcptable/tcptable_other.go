//go:build !windows && !linux

package tcptable

import (
	"errors"
	"net/netip"
)

func peers() (map[netip.Addr]struct{}, error) {
	return nil, errors.New("no TCP table on this system")
}
