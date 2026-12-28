package xray

import (
	"fmt"
	"net/netip"

	"verqis-service/internal/route"
)

// physicalInterface is where a test gives the network.
var physicalInterface = route.PhysicalInterface

// aside points the core's dials at the uplink past the adapter [beside] until
// the returned release, for a question asked while no core carries a session.
// Zero is no adapter to go past. An adapter with no way past it is an error.
func aside(beside uint64) (func(), error) {
	if err := registerControllers(); err != nil {
		return nil, err
	}
	if held := current.Load(); held != nil && !held.passing {
		return func() {}, nil
	}
	if beside == 0 && !asksAside {
		return func() {}, nil
	}
	physical, err := physicalInterface(beside)
	if err != nil {
		if beside != 0 {
			return nil, fmt.Errorf("no way past the tunnel: %w", err)
		}
		return func() {}, nil
	}
	index, server := physical.V4.Index, netip.IPv4Unspecified()
	if index == 0 {
		index, server = physical.V6.Index, netip.IPv6Unspecified()
	}
	claim := bind(&binding{passing: true}, wayOut(index, physical, nil, server))
	return func() { release(claim) }, nil
}
