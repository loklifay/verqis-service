package netstate

import (
	"context"
	"errors"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/vishvananda/netlink"
)

// NetworkManager answers per device, so the tunnel's own device, whose check
// would travel through the tunnel, is left out as Windows leaves out its adapter.
const (
	networkManagerName   = "org.freedesktop.NetworkManager"
	networkManagerPath   = "/org/freedesktop/NetworkManager"
	networkManagerDevice = "org.freedesktop.NetworkManager.Device"
)

// NMConnectivityState as NetworkManager numbers it.
const (
	connectivityNone    = 1
	connectivityPortal  = 2
	connectivityLimited = 3
	connectivityFull    = 4
)

var recent = &recentState[State]{ask: askNetworkManager, now: time.Now, limit: askLimit}

// Query answers whether anything outside answers through any device but
// [exclude], the tunnel's interface index. Zero excludes nothing. A machine
// without NetworkManager answers [Unknown], which reads as go ahead.
func Query(exclude uint64) State { return recent.query(exclude) }

func askNetworkManager(ctx context.Context, exclude uint64) State {
	bus, err := dbus.SystemBus()
	if err != nil {
		return Unknown
	}
	var devices []dbus.ObjectPath
	if err := bus.Object(networkManagerName, networkManagerPath).
		CallWithContext(ctx, networkManagerName+".GetDevices", 0).Store(&devices); err != nil {
		return Unknown
	}
	skip := ""
	if exclude != 0 {
		if link, err := netlink.LinkByIndex(int(exclude)); err == nil {
			skip = link.Attrs().Name
		}
	}
	return stateOfDevices(devices, skip, func(path dbus.ObjectPath, name string) (any, error) {
		value, err := property(ctx, bus.Object(networkManagerName, path), name)
		return value.Value(), err
	})
}

// stateOfDevices judges every device but the one named [skip]. One that would not read may
// be the one with internet, so beside it the lack of internet is not known.
func stateOfDevices(devices []dbus.ObjectPath, skip string, read func(path dbus.ObjectPath, name string) (any, error)) State {
	best := uint32(0)
	unread := false
	for _, path := range devices {
		name, err := read(path, "Interface")
		if err != nil {
			unread = unread || !deviceGone(err)
			continue
		}
		if skip != "" && name == skip {
			continue
		}
		for _, connectivity := range []string{"Ip4Connectivity", "Ip6Connectivity"} {
			value, err := read(path, connectivity)
			if err != nil {
				unread = unread || !deviceGone(err)
				continue
			}
			if state, ok := value.(uint32); ok {
				best = strongest(best, state)
			}
		}
	}
	state := stateOf(best)
	if unread && state == Unvalidated {
		return Unknown
	}
	return state
}

// deviceGone is what GDBus answers for an object that left since the devices were listed.
func deviceGone(err error) bool {
	var refused dbus.Error
	return errors.As(err, &refused) &&
		(refused.Name == "org.freedesktop.DBus.Error.UnknownObject" ||
			refused.Name == "org.freedesktop.DBus.Error.UnknownMethod")
}

// property is GetProperty of a device under the question's deadline, which
// godbus has no form of.
func property(ctx context.Context, device dbus.BusObject, name string) (dbus.Variant, error) {
	var value dbus.Variant
	err := device.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, networkManagerDevice, name).Store(&value)
	return value, err
}

// strongest lets one device with internet outrank a portal on another.
func strongest(left, right uint32) uint32 {
	rank := func(state uint32) int {
		switch state {
		case connectivityFull:
			return 4
		case connectivityPortal:
			return 3
		case connectivityLimited, connectivityNone:
			return 2
		default:
			return 0
		}
	}
	if rank(right) > rank(left) {
		return right
	}
	return left
}

func stateOf(state uint32) State {
	switch state {
	case connectivityFull:
		return Validated
	case connectivityPortal:
		return Portal
	case connectivityLimited, connectivityNone:
		return Unvalidated
	default:
		return Unknown
	}
}
