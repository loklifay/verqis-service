package tunnel

import (
	"net"

	"github.com/amnezia-vpn/amneziawg-go/v3/ipc/namedpipe"
	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/services"

	"verqis-service/internal/awgtunnel"
)

// wgConfig is the type the tunnel service reads its file into.
type wgConfig = conf.Config

func parseWgQuick(document, name string) (*wgConfig, error) {
	return awgtunnel.FromWgQuick(document, name)
}

// restrictsTraffic answers whether the tunnel service blocks beside the tunnel
// itself.
func restrictsTraffic(config *wgConfig) bool { return tunnelServiceFilters(config) }

// dialUAPI reaches the tunnel service's pipe.
func dialUAPI() (net.Conn, error) {
	path, err := services.PipePathOfTunnel(Name)
	if err != nil {
		return nil, err
	}
	return namedpipe.DialTimeout(path, uapiTimeout)
}
