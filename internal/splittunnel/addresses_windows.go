package splittunnel

import (
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"verqis-service/internal/route"
)

// Resolve builds the pair the driver rebinds between. The physical side is the
// default gateway of each family with the tunnel left out, since once the tunnel's
// routes exist the default gateway is the tunnel itself. A family with no gateway is left empty.
func Resolve(tunnelLUID uint64) (Addresses, error) {
	gatewayV4, err := route.DefaultGateway(winipcfg.AddressFamily(windows.AF_INET), tunnelLUID)
	if err != nil && !errors.Is(err, route.ErrNoGateway) {
		return Addresses{}, fmt.Errorf("reading the way out past the tunnel: %w", err)
	}
	gatewayV6, _ := route.DefaultGateway(winipcfg.AddressFamily(windows.AF_INET6), tunnelLUID)

	addresses, err := route.Addresses()
	if err != nil {
		return Addresses{}, err
	}

	tunnelV4, tunnelV6 := pick(addresses[tunnelLUID])
	physicalV4, _ := pick(addresses[gatewayV4.LUID])
	var physicalV6 netip.Addr
	if gatewayV6.LUID != 0 {
		_, physicalV6 = pick(addresses[gatewayV6.LUID])
	}

	return Addresses{
		TunnelV4:   tunnelV4,
		InternetV4: physicalV4,
		TunnelV6:   tunnelV6,
		InternetV6: physicalV6,
	}, nil
}

// throughOutage fills the physical half a machine off the network has none of: with the one [seen]
// last, so the same network returning finds the policy in place, or with [nowhere].
func (a Addresses) throughOutage(seen Addresses) Addresses {
	if a.InternetV4.IsValid() {
		return a
	}
	if !a.InternetV6.IsValid() {
		a.InternetV6 = seen.InternetV6
	}
	a.InternetV4 = seen.InternetV4
	if !a.InternetV4.IsValid() {
		a.InternetV4 = nowhere
	}
	return a
}

// pick takes one global unicast address per family off an interface, skipping the
// link-local one. For IPv6 a global address beats a unique-local one.
func pick(addresses []netip.Prefix) (netip.Addr, netip.Addr) {
	var v4, v6 netip.Addr
	for _, prefix := range addresses {
		address := prefix.Addr()
		if !address.IsGlobalUnicast() {
			continue
		}
		if address.Is4() {
			if !v4.IsValid() {
				v4 = address
			}
			continue
		}
		if !v6.IsValid() || (v6.IsPrivate() && !address.IsPrivate()) {
			v6 = address
		}
	}
	return v4, v6
}
