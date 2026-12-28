// Package route configures the machine's routing for the service: a tun adapter's addresses,
// routes and resolvers, the gateway underneath, bypass routes and pinned sockets.
// amneziawg-windows configures its own adapter, tun2socks leaves this to us.
package route

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
)

var ErrNoAdapter = errors.New("the tun adapter did not appear")

// ErrTablesTaken is another program's route in the tunnel's tables or its rule at the tunnel's
// priorities: laying over it would take its traffic, and clearing would take its routes.
var ErrTablesTaken = errors.New("another program routes through the tunnel's tables")

// Sizes are what an adapter carries per family, zero where a family is not read.
// Linux has one size for the device and reports it as IPv4.
type Sizes struct {
	IPv4, IPv6 int
}

// Smaller is the size every family takes, zero when none was read.
func (s Sizes) Smaller() int {
	if s.IPv4 == 0 || (s.IPv6 != 0 && s.IPv6 < s.IPv4) {
		return s.IPv6
	}
	return s.IPv4
}

// Difference answers what [wanted] adds to [held] and what of [held] it drops,
// each in the order it was given.
func Difference[T comparable](held, wanted []T) (fresh, stale []T) {
	holding := make(map[T]bool, len(held))
	for _, item := range held {
		holding[item] = true
	}
	wanting := make(map[T]bool, len(wanted))
	for _, item := range wanted {
		wanting[item] = true
		if !holding[item] {
			fresh = append(fresh, item)
		}
	}
	for _, item := range held {
		if !wanting[item] {
			stale = append(stale, item)
		}
	}
	return fresh, stale
}

// pollInterval backs up the change callbacks in case a notification never
// arrives.
const pollInterval = time.Second

// FallbackMetric weighs a session's routes when only chosen programs are inside: on Windows its
// default route loses to any physical one, on Linux it lives in a table only their mark looks up.
const FallbackMetric uint32 = 9000

type Plan struct {
	Addresses []netip.Prefix
	Routes    []netip.Prefix
	DNS       []netip.Addr
	Metric    uint32
	// MTU is set on Windows alone, where a Wintun adapter comes up at 65535. Zero leaves it.
	MTU uint32
}

// Counters are what the adapter has carried since it came up.
type Counters struct {
	ReceivedBytes   uint64
	SentBytes       uint64
	ReceivedPackets uint64
	SentPackets     uint64
}

// waitFor polls [ready] until true or [timeout], woken by [watch] and by a tick.
// A watch that fails to register leaves the tick.
func waitFor(
	ready func() bool,
	timeout time.Duration,
	watch func(func()) (func(), error),
) bool {
	if ready() {
		return true
	}

	changed := make(chan struct{}, 1)
	notify := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	if watch != nil {
		if unregister, err := watch(notify); err == nil {
			defer unregister()
		}
	}
	// Asked again: what appeared while the callback was registering notified nobody.
	if ready() {
		return true
	}

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()

	for {
		select {
		case <-changed:
		case <-tick.C:
		case <-deadline.C:
			return ready()
		}
		if ready() {
			return true
		}
	}
}

// ErrSessionEnded is a set stopped because its session ended, not a failure.
var ErrSessionEnded = errors.New("the session ended while its routes were going in")

// abortCheckEvery bounds how long a stop waits on a country's twenty-two thousand
// routes without checking before every one.
const abortCheckEvery = 256

// keptFailures caps the errors a set reports, so a vanished adapter does not flood the ring.
const keptFailures = 8

// layEach adds [items] one at a time and answers how many went in, the first
// failures, and with [ErrSessionEnded] the items an ended session left untried.
func layEach[T any](items []T, current func() bool, add func(T) error) (laid int, untried []T, err error) {
	var failures []error
	skipped := 0
	for index, item := range items {
		if index%abortCheckEvery == 0 && current != nil && !current() {
			return laid, items[index:], ErrSessionEnded
		}
		err := add(item)
		switch {
		case err == nil:
			laid++
		case len(failures) < keptFailures:
			failures = append(failures, err)
		default:
			skipped++
		}
	}
	if skipped > 0 {
		failures = append(failures, fmt.Errorf("and %d more like it", skipped))
	}
	return laid, nil, errors.Join(failures...)
}

// SplitDefault covers the address space without replacing the physical default
// route, so nothing needs restoring. The IPv4 halves are the original's.
func SplitDefault() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("1.0.0.0/8"),
		netip.MustParsePrefix("2.0.0.0/7"),
		netip.MustParsePrefix("4.0.0.0/6"),
		netip.MustParsePrefix("8.0.0.0/5"),
		netip.MustParsePrefix("16.0.0.0/4"),
		netip.MustParsePrefix("32.0.0.0/3"),
		netip.MustParsePrefix("64.0.0.0/2"),
		netip.MustParsePrefix("128.0.0.0/1"),
		// Global unicast IPv6, as the Android module routes it.
		netip.MustParsePrefix("2000::/3"),
	}
}
