package tunnel

import (
	"sync"

	"github.com/vishvananda/netlink"

	"verqis-service/internal/logging"
)

// subscribeToNetwork hears links, addresses and routes: a cable pulled says so
// only as a link going down.
func subscribeToNetwork(notify, lost func()) (func(), error) {
	return netlinkSubscriptions{
		links:     netlink.LinkSubscribe,
		addresses: netlink.AddrSubscribe,
		routes:    netlink.RouteSubscribe,
	}.subscribe(notify, lost)
}

type netlinkSubscriptions struct {
	links     func(chan<- netlink.LinkUpdate, <-chan struct{}) error
	addresses func(chan<- netlink.AddrUpdate, <-chan struct{}) error
	routes    func(chan<- netlink.RouteUpdate, <-chan struct{}) error
}

// subscribe ends all three once any one closes by itself, a socket that failed
// or overflowed, and calls [lost]: the other two would never carry what it did.
func (s netlinkSubscriptions) subscribe(notify, lost func()) (func(), error) {
	done := make(chan struct{})
	end := sync.OnceFunc(func() { close(done) })
	links := make(chan netlink.LinkUpdate, 16)
	addresses := make(chan netlink.AddrUpdate, 16)
	routes := make(chan netlink.RouteUpdate, 16)
	if err := s.links(links, done); err != nil {
		end()
		return nil, err
	}
	// Read to its end: netlink blocks on a full channel and closing the socket does not free it.
	if err := s.addresses(addresses, done); err != nil {
		end()
		go drain(links)
		return nil, err
	}
	if err := s.routes(routes, done); err != nil {
		end()
		go drain(links)
		go drain(addresses)
		return nil, err
	}
	ended := func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
	go func() {
		defer logging.Recover("the network being watched")
		// Drained to the last: netlink blocks on a full channel until it closes.
		for links != nil || addresses != nil || routes != nil {
			var open bool
			select {
			case _, open = <-links:
				if !open {
					links = nil
				}
			case _, open = <-addresses:
				if !open {
					addresses = nil
				}
			case _, open = <-routes:
				if !open {
					routes = nil
				}
			}
			switch {
			case ended():
			case open:
				notify()
			default:
				end()
				lost()
			}
		}
	}()
	return end, nil
}

func drain[T any](updates <-chan T) {
	for range updates {
	}
}
