package xray

import (
	"context"
	"errors"
	"fmt"
	"time"

	"verqis.local/xrayprobe"
)

var ErrNoGreeting = xrayprobe.ErrNoGreeting

type Greeting = xrayprobe.Greeting

// Knock opens a TCP connection to each of [doors], past the tunnel adapter
// [beside] and the kill switch as the core's own dials go.
func Knock(ctx context.Context, doors []string, timeout time.Duration, beside uint64) ([]string, error) {
	done, err := aside(beside)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	defer done()
	answers := make([]string, len(doors))
	for index, door := range xrayprobe.Knock(ctx, doors, timeout) {
		answers[index] = string(door)
	}
	return answers, nil
}

// Greet opens the TLS of the server [raw] dials first, as a session does, past
// the tunnel adapter [beside].
func Greet(ctx context.Context, raw []byte, timeout time.Duration, beside uint64) (Greeting, error) {
	document, err := probeDocument(raw)
	if err != nil {
		return Greeting{}, err
	}
	done, err := aside(beside)
	if err != nil {
		return Greeting{}, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	defer done()
	greeting, err := xrayprobe.Greet(ctx, document, timeout)
	if errors.Is(err, xrayprobe.ErrInvalidDocument) {
		return Greeting{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	return greeting, err
}
