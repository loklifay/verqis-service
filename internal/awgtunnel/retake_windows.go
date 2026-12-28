package awgtunnel

import (
	"log"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/windows"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"
)

// ConfigOperation asks the running service to reread its config file after the
// manager wrote another server over it. Filters, monitors and size follow, the
// addresses, routes and resolvers stay the manager's. Answered as [EntryOperation].
const ConfigOperation = "set_config=1\n"

// OpenOperation takes the service's block off while another engine's session
// rises beside it to take over. [ConfigOperation] puts the block back.
const OpenOperation = "set_open=1\n"

func retake(path string, watcher *interfaceWatcher, tun *tun.NativeTun) error {
	config, err := loadConfig(path)
	if err != nil {
		return err
	}
	config.DeduplicateNetworkEntries()
	if err := replaceFirewall(config, tun); err != nil {
		return err
	}
	return watcher.retake(config)
}

// retake has every family already set up follow [conf]. A family's old monitor
// is closed before the new one makes its first pass. If the new one cannot
// stand, the old config is followed again.
func (iw *interfaceWatcher) retake(conf *conf.Config) error {
	iw.setupMutex.Lock()
	defer iw.setupMutex.Unlock()
	if iw.closing {
		return nil
	}
	previous := iw.conf
	iw.conf = conf
	if iw.tun == nil {
		return nil
	}
	if err := iw.sizes.follow(conf); err != nil {
		return err
	}
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		routes := iw.routesOf(family)
		if *routes == nil {
			continue
		}
		(*routes).Close()
		next, err := iw.monitor(family, conf)
		if err != nil {
			if sizeErr := iw.sizes.follow(previous); sizeErr != nil {
				log.Printf("The size of the previous config did not come back: %v", sizeErr)
			}
			if back, backErr := iw.monitor(family, previous); backErr == nil {
				*routes = back
			} else {
				log.Printf("The default routes are not followed until the next config: %v", backErr)
			}
			return err
		}
		*routes = next
		if err := tuneInterface(family, conf, iw.tun); err != nil {
			return err
		}
	}
	return nil
}

func (iw *interfaceWatcher) monitor(family winipcfg.AddressFamily, conf *conf.Config) (*routeMonitor, error) {
	return monitorDefaultRoutes(family, iw.binder, iw.sizes, hasDefaultRoute(family, conf.Peers), iw.tun)
}

// tuneInterface sizes and weighs the interface as [configureInterface] does,
// leaving a size the monitor keeps alone.
func tuneInterface(family winipcfg.AddressFamily, conf *conf.Config, tun *tun.NativeTun) error {
	ipif, err := winipcfg.LUID(tun.LUID()).IPInterface(family)
	if err != nil {
		return err
	}
	if conf.Interface.MTU > 0 {
		ipif.NLMTU = uint32(conf.Interface.MTU)
		tun.ForceMTU(int(ipif.NLMTU))
	}
	weights.weigh(ipif, routesDefault(family, conf))
	return ipif.Set()
}

// routesDefault is the default route [configureInterface] lays for [family]:
// a peer's /0 of a family the interface has an address in.
func routesDefault(family winipcfg.AddressFamily, conf *conf.Config) bool {
	bits := 32
	if family == windows.AF_INET6 {
		bits = 128
	}
	addressed := false
	for _, address := range conf.Interface.Addresses {
		addressed = addressed || address.Bits() == uint8(bits)
	}
	if !addressed {
		return false
	}
	for _, peer := range conf.Peers {
		for _, allowed := range peer.AllowedIPs {
			if allowed.Cidr == 0 && allowed.Bits() == uint8(bits) {
				return true
			}
		}
	}
	return false
}
