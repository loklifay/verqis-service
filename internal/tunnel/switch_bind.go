package tunnel

import (
	"net"
	"sync"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// switchBind carries a device on one first hop and then on another: the
// device's BindUpdate closes the hop it had opened and opens the one put in
// place by [switchBind.swap].
type switchBind struct {
	mutex  sync.Mutex
	next   conn.Bind
	opened atomic.Pointer[conn.Bind]
}

func newSwitchBind(inner conn.Bind) *switchBind { return &switchBind{next: inner} }

// swap puts [next] in place for the next opening and answers what was there.
func (b *switchBind) swap(next conn.Bind) conn.Bind {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	previous := b.next
	b.next = next
	return previous
}

func (b *switchBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	next := b.next
	receive, actual, err := next.Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.opened.Store(&next)
	return receive, actual, nil
}

func (b *switchBind) Close() error {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	opened := b.opened.Swap(nil)
	if opened == nil {
		return nil
	}
	return (*opened).Close()
}

func (b *switchBind) current() conn.Bind {
	if opened := b.opened.Load(); opened != nil {
		return *opened
	}
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.next
}

func (b *switchBind) SetMark(mark uint32) error { return b.current().SetMark(mark) }

func (b *switchBind) BatchSize() int { return b.current().BatchSize() }

func (b *switchBind) ParseEndpoint(text string) (conn.Endpoint, error) {
	return b.current().ParseEndpoint(text)
}

func (b *switchBind) Send(packets [][]byte, endpoint conn.Endpoint) error {
	opened := b.opened.Load()
	if opened == nil {
		return net.ErrClosed
	}
	return (*opened).Send(packets, endpoint)
}
