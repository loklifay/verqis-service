package tunnel

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// fakeSocket stands in for one netlink subscription: it closes its channel once
// the socket fails or [done] closes, as netlink does.
type fakeSocket[T any] struct {
	once    sync.Once
	updates chan<- T
	done    <-chan struct{}
}

func (s *fakeSocket[T]) subscribe(updates chan<- T, done <-chan struct{}) error {
	s.updates, s.done = updates, done
	go func() {
		<-done
		s.fail()
	}()
	return nil
}

func (s *fakeSocket[T]) fail() { s.once.Do(func() { close(s.updates) }) }

type fakeNetlink struct {
	links     fakeSocket[netlink.LinkUpdate]
	addresses fakeSocket[netlink.AddrUpdate]
	routes    fakeSocket[netlink.RouteUpdate]
}

// fakeNetlinks hands every subscription a netlink of its own.
type fakeNetlinks struct {
	mutex  sync.Mutex
	issued []*fakeNetlink
}

func (n *fakeNetlinks) subscribe(notify, lost func()) (func(), error) {
	socket := &fakeNetlink{}
	unsubscribe, err := netlinkSubscriptions{
		links:     socket.links.subscribe,
		addresses: socket.addresses.subscribe,
		routes:    socket.routes.subscribe,
	}.subscribe(notify, lost)
	if err == nil {
		n.mutex.Lock()
		n.issued = append(n.issued, socket)
		n.mutex.Unlock()
	}
	return unsubscribe, err
}

func (n *fakeNetlinks) count() int {
	n.mutex.Lock()
	defer n.mutex.Unlock()
	return len(n.issued)
}

func (n *fakeNetlinks) at(index int) *fakeNetlink {
	n.mutex.Lock()
	defer n.mutex.Unlock()
	return n.issued[index]
}

func TestRoutesNoLongerHeardAreSubscribedToAgain(t *testing.T) {
	netlinks := &fakeNetlinks{}
	var settled atomic.Int32
	watch := watchNetworkBy(netlinks.subscribe, quickWatch(time.Millisecond, time.Millisecond, time.Hour),
		func() { settled.Add(1) }, func() {}, func(time.Duration) {})
	defer watch.stop()
	first := netlinks.at(0)

	first.routes.fail()
	waitFor(t, "a second subscription", func() bool { return netlinks.count() == 2 })
	waitFor(t, "the pass after the second subscription", func() bool { return settled.Load() == 1 })
	netlinks.at(1).routes.updates <- netlink.RouteUpdate{}

	waitFor(t, "a pass for the route heard again", func() bool { return settled.Load() == 2 })
	select {
	case <-first.links.done:
	default:
		t.Error("the links of the subscription that lost its routes are still heard")
	}
}

func TestAnEndedSubscriptionIsNotLost(t *testing.T) {
	var lost atomic.Int32
	socket := &fakeNetlink{}
	unsubscribe, err := netlinkSubscriptions{
		links:     socket.links.subscribe,
		addresses: socket.addresses.subscribe,
		routes:    socket.routes.subscribe,
	}.subscribe(func() {}, func() { lost.Add(1) })
	if err != nil {
		t.Fatal(err)
	}

	unsubscribe()
	time.Sleep(20 * time.Millisecond)

	if got := lost.Load(); got != 0 {
		t.Errorf("an unsubscribe was taken for a loss %d times", got)
	}
}

// TestARefusedSubscriptionLetsTheOneBeforeItGo is netlink's sender blocked on a
// full channel, which only a reader frees: closing the socket does not.
func TestARefusedSubscriptionLetsTheOneBeforeItGo(t *testing.T) {
	exited := make(chan struct{})
	flooding := func(updates chan<- netlink.LinkUpdate, done <-chan struct{}) error {
		go func() {
			defer close(exited)
			defer close(updates)
			for range cap(updates) + 1 {
				updates <- netlink.LinkUpdate{}
			}
			<-done
		}()
		return nil
	}
	socket := &fakeNetlink{}
	_, err := netlinkSubscriptions{
		links:     flooding,
		addresses: func(chan<- netlink.AddrUpdate, <-chan struct{}) error { return errors.New("no socket") },
		routes:    socket.routes.subscribe,
	}.subscribe(func() {}, func() {})
	if err == nil {
		t.Fatal("a refused subscription was accepted")
	}

	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Error("the subscription before the refused one is still sending")
	}
}
