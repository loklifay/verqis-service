package tunnel

import (
	"errors"
	"net"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// countingBind counts what was sent through it while open.
type countingBind struct {
	conn.Bind
	open bool
	sent int
}

func (b *countingBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.open = true
	return nil, 51820, nil
}

func (b *countingBind) Close() error {
	b.open = false
	return nil
}

func (b *countingBind) Send([][]byte, conn.Endpoint) error {
	b.sent++
	return nil
}

func TestADeviceMovesToTheNextHopWhenItReopensItsBind(t *testing.T) {
	first, second := &countingBind{}, &countingBind{}
	bind := newSwitchBind(first)
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	_ = bind.Send(nil, nil)

	if previous := bind.swap(second); previous != first {
		t.Fatal("the swap answered another hop than the one in place")
	}
	_ = bind.Send(nil, nil)
	_ = bind.Close()
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	_ = bind.Send(nil, nil)

	if first.sent != 2 || second.sent != 1 {
		t.Errorf("sent %d through the first hop and %d through the second", first.sent, second.sent)
	}
	if first.open || !second.open {
		t.Errorf("first open: %v, second open: %v", first.open, second.open)
	}
}

func TestAClosedSwitchSendsNothing(t *testing.T) {
	bind := newSwitchBind(&countingBind{})
	if err := bind.Send(nil, nil); !errors.Is(err, net.ErrClosed) {
		t.Errorf("got %v", err)
	}
}
