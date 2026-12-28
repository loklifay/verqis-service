package xray

import (
	"net/netip"

	"github.com/xtls/xray-core/app/router"
)

// SetConnectedSubnets sets the subnets the connected-only local networks rule of every core matches. Nil sets none.
func SetConnectedSubnets(subnets []netip.Prefix) { router.SetConnectedSubnets(subnets) }
