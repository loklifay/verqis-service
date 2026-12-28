package tunnel

import (
	"net"

	"verqis-service/internal/wgconf"
)

// wgConfig is the same parser as on Windows, without its store.
type wgConfig = wgconf.Config

// parseWgQuick leaves a config without an MTU line at zero, as the Windows
// service does: the engine then sizes the tunnel by the uplink.
func parseWgQuick(document, name string) (*wgConfig, error) {
	config, err := wgconf.FromWgQuick(document, name)
	if err != nil {
		return nil, err
	}
	if !wgconf.NamesMTU(document) {
		config.Interface.MTU = 0
	}
	return config, nil
}

// restrictsTraffic is false: the engine in this process installs no filters,
// and the kill switch's are the only ones.
func restrictsTraffic(*wgConfig) bool { return false }

// dialUAPI reaches the socket the engine in this process listens on, the one
// `awg show` reads too.
func dialUAPI() (net.Conn, error) {
	return net.DialTimeout("unix", uapiSocket(), uapiTimeout)
}

// uapiSocket is where ipc.UAPIOpen puts it, as the package keeps the path private.
func uapiSocket() string { return "/var/run/amneziawg/" + Name + ".sock" }
