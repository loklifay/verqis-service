package apptraffic

import "net/netip"

// staysInside answers whether bytes between two ends never leave the machine:
// they go to loopback, or from one of its own addresses to the same one.
func staysInside(one, other netip.Addr) bool {
	one, other = one.Unmap(), other.Unmap()
	return one.IsLoopback() || other.IsLoopback() || one == other
}
