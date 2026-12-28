package netstate

import (
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"
)

// deviceReads is NetworkManager's answer about one device: its connectivity, or why it would not read.
type deviceReads struct {
	connectivity uint32
	err          error
}

func stateWith(reads ...deviceReads) State {
	devices := make([]dbus.ObjectPath, 0, len(reads))
	byPath := map[dbus.ObjectPath]deviceReads{}
	for index, device := range reads {
		path := dbus.ObjectPath([]string{"/first", "/second"}[index])
		devices = append(devices, path)
		byPath[path] = device
	}
	return stateOfDevices(devices, "", func(path dbus.ObjectPath, name string) (any, error) {
		if name == "Interface" {
			return string(path), nil
		}
		return byPath[path].connectivity, byPath[path].err
	})
}

func TestADeviceThatWouldNotReadLeavesTheLackOfInternetUnknown(t *testing.T) {
	unread := deviceReads{err: errors.New("the bus did not answer in time")}
	gone := deviceReads{err: dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownObject"}}
	for _, c := range []struct {
		name   string
		device deviceReads
		beside deviceReads
		want   State
	}{
		{"limited", deviceReads{connectivity: connectivityLimited}, unread, Unknown},
		{"none", deviceReads{connectivity: connectivityNone}, unread, Unknown},
		{"full", deviceReads{connectivity: connectivityFull}, unread, Validated},
		{"a portal", deviceReads{connectivity: connectivityPortal}, unread, Portal},
		{"limited beside a device that left", deviceReads{connectivity: connectivityLimited}, gone, Unvalidated},
		{"limited beside one with no state", deviceReads{connectivity: connectivityLimited}, deviceReads{}, Unvalidated},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := stateWith(c.device, c.beside); got != c.want {
				t.Errorf("read first: %q, want %q", got, c.want)
			}
			if got := stateWith(c.beside, c.device); got != c.want {
				t.Errorf("read last: %q, want %q", got, c.want)
			}
		})
	}
}

func TestADeviceWhoseNameWouldNotReadIsUnread(t *testing.T) {
	got := stateOfDevices([]dbus.ObjectPath{"/first", "/second"}, "tun0", func(path dbus.ObjectPath, name string) (any, error) {
		switch {
		case path == "/first":
			return nil, errors.New("the bus did not answer in time")
		case name == "Interface":
			return "eth0", nil
		default:
			return uint32(connectivityLimited), nil
		}
	})

	if got != Unknown {
		t.Errorf("%q, want %q", got, Unknown)
	}
}
