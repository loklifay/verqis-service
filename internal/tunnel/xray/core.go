package xray

import (
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet/reality"

	"verqis-service/internal/logging"
	"verqis-service/internal/route"
	"verqis.local/xrayprobe/dials"
)

// Core is the engine alone, with no stack, adapter or routes: the whole proxy
// mode for XRay, which stops at the core's password-protected SOCKS port.
type Core struct {
	// mutex keeps the instance from closing while its counters are read.
	mutex    sync.RWMutex
	closed   bool
	instance *core.Instance
	hop      Hop
	tags     []string
	remote   []string
	inbound  string

	// offered keeps Offered from stepping back, as the inbound and outbounds count at different times.
	offered atomic.Uint64
}

// StartCore raises the core. The config must carry the caller's inbound, so the port is stable.
func StartCore(config *Config) (*Core, error) {
	if config.SocksPort == 0 {
		return nil, fmt.Errorf("%w: the proxy port was not chosen", ErrInvalidConfig)
	}
	if err := registerControllers(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	// No adapter takes the server's route from the uplink here.
	hop, err := raiseHop(config, route.Physical{})
	if err != nil {
		return nil, err
	}
	instance, err := startCore(config.Document)
	if err != nil {
		closeHop(hop)
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	return &Core{
		instance: instance,
		hop:      hop,
		tags:     config.OutboundTags,
		remote:   config.RemoteTags,
		inbound:  config.InboundTag,
	}, nil
}

// Past the preshared key's codes 0–3 of [tunnel.Statistics.PostQuantum].
const (
	postQuantumHybrid    = 4
	postQuantumClassical = 5
)

// PostQuantum is the group of the newest REALITY handshake as the client's code, zero before the first.
// The patched core keeps one value per process, so a probe can overwrite it.
func PostQuantum() int {
	switch reality.LastKeyShare() {
	case reality.KeyShareHybrid:
		return postQuantumHybrid
	case reality.KeyShareClassical:
		return postQuantumClassical
	}
	return 0
}

// Traffic is what left by every outbound and came back, read in-process from
// the stats manager as on Android.
func (c *Core) Traffic() (uint64, uint64) { return c.trafficOf(c.tags) }

// RemoteTraffic is what went to the server and came back from it.
func (c *Core) RemoteTraffic() (uint64, uint64) { return c.trafficOf(c.remote) }

// Offered is what applications sent the server's way: in through the port, and
// not out through an outbound that ends short of the server.
func (c *Core) Offered() uint64 {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	if c.closed || c.inbound == "" {
		return 0
	}
	manager := c.instance.Stats
	asked := counterValue(manager, "inbound>>>"+c.inbound+">>>traffic>>>uplink")
	for _, tag := range c.tags {
		if !slices.Contains(c.remote, tag) {
			asked -= min(asked, counterValue(manager, "outbound>>>"+tag+">>>traffic>>>uplink"))
		}
	}
	for {
		floor := c.offered.Load()
		if asked <= floor || c.offered.CompareAndSwap(floor, asked) {
			return max(asked, floor)
		}
	}
}

func (c *Core) trafficOf(tags []string) (uint64, uint64) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	if c.closed {
		return 0, 0
	}
	return trafficOf(c.instance, tags)
}

func trafficOf(instance *core.Instance, tags []string) (uplink, downlink uint64) {
	for _, tag := range tags {
		uplink += counterValue(instance.Stats, "outbound>>>"+tag+">>>traffic>>>uplink")
		downlink += counterValue(instance.Stats, "outbound>>>"+tag+">>>traffic>>>downlink")
	}
	return uplink, downlink
}

func counterValue(manager *stats.Instance, name string) uint64 {
	counter := manager.GetCounter(name)
	if counter == nil {
		return 0
	}
	value := counter.Value()
	if value < 0 {
		return 0
	}
	return uint64(value)
}

func (c *Core) Explain(name string, addresses []netip.Addr) ([]Route, error) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	if c.closed {
		return nil, ErrNoRouter
	}
	return Explain(c.instance, name, addresses)
}

func (c *Core) Close() {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	if err := c.instance.Close(); err != nil {
		logging.Printf("could not close the core: %v", err)
	}
	dials.CloseStopped()
	closeHop(c.hop)
}

// forgetLoadedGeoData runs a full collection, as the core caches loaded sets by
// file name in a weak map and a new session would get the sets of replaced tables.
func forgetLoadedGeoData() {
	runtime.GC()
}
