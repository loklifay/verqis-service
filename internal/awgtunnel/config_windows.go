package awgtunnel

import (
	"os"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/conf/dpapi"

	"verqis-service/internal/wgconf"
)

// FromWgQuick is [conf.FromWgQuick] leaving a config without an MTU line at
// zero, which sizes the adapter by the uplink and follows it: the parser makes
// it 1420, and an MTU line of zero does not parse.
func FromWgQuick(text, name string) (*conf.Config, error) {
	config, err := conf.FromWgQuick(text, name)
	if err != nil {
		return nil, err
	}
	if !wgconf.NamesMTU(text) {
		config.Interface.MTU = 0
	}
	return config, nil
}

// loadConfig is [conf.LoadFromPath] on the terms of [FromWgQuick]. The file is
// the manager's, in UTF-8.
func loadConfig(path string) (*conf.Config, error) {
	name, err := conf.NameFromPath(path)
	if err != nil {
		return nil, err
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if conf.PathIsEncrypted(path) {
		if text, err = dpapi.Decrypt(text, name); err != nil {
			return nil, err
		}
	}
	return FromWgQuick(string(text), name)
}
