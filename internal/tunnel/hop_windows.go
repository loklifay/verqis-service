package tunnel

import (
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"

	"verqis-service/internal/logging"
	"verqis-service/internal/retry"
)

func uplinkPrefix() string { return "" }

// uplinkBind sends a first hop's sockets out by the uplink past the adapter's
// split default, as the core's own dials are sent. The interface is set again
// on every open: the device reopens its bind, and a socket forgets it.
type uplinkBind struct {
	conn.Bind
	// server is what the sockets reach, invalid on the way straight: the peers are the device's and change under it.
	server netip.Addr

	// mutex is held while the sockets open and are pinned, so the interface asked for last is the one they keep.
	mutex sync.Mutex
	open  bool
	v4    pinning
	v6    pinning

	// retry pins again what [pinning.owed] says, as the watcher takes it for pinned.
	retry retry.Paced
}

type pinning struct {
	index     uint32
	blackhole bool
	owed      bool
}

const (
	firstPinRetry = time.Second
	lastPinRetry  = 30 * time.Second
)

// newUplinkBind pins the sockets of [server]'s family to [uplink], zero pins nothing.
func newUplinkBind(inner conn.Bind, uplink uint32, server netip.Addr) *uplinkBind {
	b := &uplinkBind{Bind: inner, server: server.Unmap()}
	if b.server.Is6() {
		b.v6.index = uplink
	} else {
		b.v4.index = uplink
	}
	return b
}

// Open fails where the sockets towards the server would leave unpinned. A
// refusal of any other family is logged and owed.
func (b *uplinkBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	receive, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.open = true
	if err := errors.Join(b.pinOpened(&b.v4), b.pinOpened(&b.v6)); err != nil {
		_ = b.closeLocked()
		return nil, 0, err
	}
	return receive, actual, nil
}

func (b *uplinkBind) Close() error {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.closeLocked()
}

func (b *uplinkBind) closeLocked() error {
	b.open = false
	b.v4.owed, b.v6.owed = false, false
	return b.Bind.Close()
}

// pinOpened silences a refused family with no server known, as its packets
// would loop into the adapter, and fails only where that is refused too.
func (b *uplinkBind) pinOpened(family *pinning) error {
	if *family == (pinning{}) {
		return nil
	}
	err := b.set(family, family.index, family.blackhole)
	if err == nil {
		return nil
	}
	if !b.server.IsValid() {
		if silenced := b.set(family, 0, true); silenced != nil {
			return errors.Join(err, silenced)
		}
	} else if !b.unused(family) {
		return err
	}
	logging.Printf("A socket reopened by the first hop was not pinned to interface %d, trying again: %v", family.index, err)
	b.oweLocked(family)
	return nil
}

// unused answers whether the server is known to be reached over the other family.
func (b *uplinkBind) unused(family *pinning) bool {
	return b.server.IsValid() && b.server.Is6() != (family == &b.v6)
}

func (b *uplinkBind) oweLocked(family *pinning) {
	family.owed = true
	b.retry.After(firstPinRetry, lastPinRetry, b.pinOwed)
}

func (b *uplinkBind) pinOwed() {
	defer logging.Recover("pinning a first hop again")
	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.retry.Started()
	for _, family := range []*pinning{&b.v4, &b.v6} {
		if !family.owed {
			continue
		}
		if b.set(family, family.index, family.blackhole) != nil {
			b.oweLocked(family)
			continue
		}
		family.owed = false
		logging.Printf("The first hop's socket is pinned to interface %d", family.index)
	}
	if !b.v4.owed && !b.v6.owed {
		b.retry.Settled()
	}
}

// Rebind moves the open sockets, and the ones opened later, to [uplink]. Zero
// leaves the open ones where they are: unpinned they would loop into the adapter.
func (b *uplinkBind) Rebind(uplink uint32) error {
	if uplink == 0 {
		b.mutex.Lock()
		defer b.mutex.Unlock()
		b.v4, b.v6 = pinning{}, pinning{}
		return nil
	}
	if b.server.Is6() {
		return b.BindSocketToInterface6(uplink, false)
	}
	return b.BindSocketToInterface4(uplink, false)
}

// BindSocketToInterface4 is how the watcher of the tunnel service carrying the
// hop moves it, one family at a time.
func (b *uplinkBind) BindSocketToInterface4(index uint32, blackhole bool) error {
	return b.move(&b.v4, index, blackhole)
}

func (b *uplinkBind) BindSocketToInterface6(index uint32, blackhole bool) error {
	return b.move(&b.v6, index, blackhole)
}

// move leaves closed sockets to [uplinkBind.Open], which pins them as they open.
func (b *uplinkBind) move(family *pinning, index uint32, blackhole bool) error {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	family.index, family.blackhole = index, blackhole
	if !b.open {
		return nil
	}
	err := b.set(family, index, blackhole)
	if err == nil {
		family.owed = false
	} else if b.unused(family) {
		// The hop is taken without it, and then nobody asks again.
		b.oweLocked(family)
	}
	return err
}

func (b *uplinkBind) set(family *pinning, index uint32, blackhole bool) error {
	pinned, ok := b.Bind.(conn.BindSocketToInterface)
	if !ok {
		return errors.New("the first hop's sockets cannot be pinned to an interface")
	}
	if family == &b.v6 {
		return pinned.BindSocketToInterface6(index, blackhole)
	}
	return pinned.BindSocketToInterface4(index, blackhole)
}
