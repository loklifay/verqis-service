package awgtunnel

import (
	"errors"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// Carriage is what the device sends through and what the default-route
// watcher pins to the uplink. Stop ends it once the device is closed.
type Carriage struct {
	Bind conn.Bind
	Pin  conn.BindSocketToInterface
	Stop func()

	// Wrap is the interface the device runs on in place of the adapter itself. Nil
	// runs it on the adapter.
	Wrap func(adapter tun.Device) tun.Device

	// Move carries the running device on another hop when the manager asks
	// with [EntryOperation]. Nil takes no such request.
	Move func(dev *device.Device) error

	// Port answers [PortOperation] for the hop whose sockets leave the machine.
	// Nil gives the device itself a new port.
	Port func(dev *device.Device) error
}

func (c Carriage) wrap(adapter tun.Device) tun.Device {
	if c.Wrap != nil {
		return c.Wrap(adapter)
	}
	return adapter
}

func (c Carriage) newPort(dev *device.Device) error {
	if c.Port != nil {
		return c.Port(dev)
	}
	return NewPort(dev)
}

// Carrier raises the carriage after privileges are dropped. Nil carries the
// device on the default bind, as upstream does.
type Carrier func(logger *device.Logger) (Carriage, error)

// EntryOperation opens a UAPI connection of its own and is answered with an
// errno line, as `set=1` is.
const EntryOperation = "set_entry=1\n"

func carry(carrier Carrier, logger *device.Logger) (Carriage, error) {
	if carrier != nil {
		return carrier(logger)
	}
	bind := conn.NewDefaultBind()
	pin, ok := bind.(conn.BindSocketToInterface)
	if !ok {
		return Carriage{}, errors.New("the default bind cannot be pinned to an interface")
	}
	return Carriage{Bind: bind, Pin: pin}, nil
}
