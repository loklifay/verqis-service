package tunnel

import (
	"errors"
	"net"
	"strings"

	"verqis-service/internal/route"
	"verqis-service/internal/tunnel/xray"
)

// errAdapterStillUp puts the cleanup off to the next start: the network of an
// adapter that is up is the one Windows uses now.
var errAdapterStillUp = errors.New("an adapter of the tunnel is still up")

func forgetOwnNetworks() (int, error) {
	for _, adapter := range []string{Name, xray.AdapterName} {
		if _, err := net.InterfaceByName(adapter); err == nil {
			return 0, errAdapterStillUp
		}
	}
	return route.ForgetOwnNetworks(ownNetworkName)
}

// ownNetworkName answers whether Windows named a network after one of the
// tunnel's adapters, with the number it adds to tell networks apart or without.
func ownNetworkName(name string) bool {
	for _, adapter := range []string{Name, xray.AdapterName} {
		rest, ok := strings.CutPrefix(name, adapter)
		if !ok {
			continue
		}
		if rest == "" {
			return true
		}
		number, spaced := strings.CutPrefix(rest, " ")
		if spaced && number != "" && strings.Trim(number, "0123456789") == "" {
			return true
		}
	}
	return false
}
