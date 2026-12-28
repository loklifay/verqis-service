package tunnel

import (
	"context"
	"errors"
	"fmt"
	"time"

	"verqis-service/internal/tunnel/xray"
)

// Probe time bounds, since any interactive user may ask through the pipe.
const (
	minProbeTimeout = time.Second
	maxProbeTimeout = 20 * time.Second
)

// ProbeAnswer is one entrance: its round trip, nothing at all, or why it could
// not be asked.
type ProbeAnswer struct {
	RoundTrip time.Duration
	Answered  bool

	// Unaskable is `document` for one the core refuses, `core` for a core that
	// would not start, empty for an entrance that was asked.
	Unaskable string

	// Frozen is an entrance asked past the freeze threshold whose answer
	// stalled or was cut.
	Frozen bool

	// Silence is why an entrance asked went unanswered, as [xray.Silence] words.
	Silence string
}

// probeBatches are the batches asked together across every client, each a
// core and up to its own asks at once. A later one waits for a place.
var probeBatches = make(chan struct{}, 2)

// ProbeXray asks every XRay document for the probe page through a core of its
// own, each under [timeout], [atOnce] cores together, and answers in their
// order. A [freezeHost] asks that host past the freeze threshold.
func ProbeXray(
	ctx context.Context, documents [][]byte, timeout time.Duration, atOnce int, freezeHost string,
) []ProbeAnswer {
	answers := make([]ProbeAnswer, len(documents))
	if ctx.Err() != nil {
		return answers
	}
	select {
	case probeBatches <- struct{}{}:
		defer func() { <-probeBatches }()
	case <-ctx.Done():
		return answers
	}
	each := min(max(timeout, minProbeTimeout), maxProbeTimeout)
	elapsed, failures := xray.ProbeAll(ctx, documents, each, atOnce, freezeHost, probedBeside())
	for index, err := range failures {
		switch {
		case err == nil:
			answers[index] = ProbeAnswer{RoundTrip: elapsed[index], Answered: true}
		case errors.Is(err, xray.ErrFrozen):
			answers[index] = ProbeAnswer{Frozen: true}
		case errors.Is(err, xray.ErrNoAnswer):
			answers[index] = ProbeAnswer{Silence: xray.Silence(err)}
		case errors.Is(err, xray.ErrInvalidConfig):
			answers[index] = ProbeAnswer{Unaskable: "document"}
		default:
			answers[index] = ProbeAnswer{Unaskable: "core"}
		}
	}
	return answers
}

// mostDoors is what one look at a server may knock on.
const mostDoors = 4

// ServerReach is how far a connection to a server gets, in the words of
// [xray.Knock] and [xray.Greet]. Greeting is empty for an entrance not greeted.
type ServerReach struct {
	Doors    []string
	Greeting xray.Greeting
}

// ReachServer opens a TCP connection to each of [doors], the ones past
// [mostDoors] left unanswered, and greets the entrance of [document] where one
// is given, each step under [timeout].
func ReachServer(
	ctx context.Context, doors []string, document []byte, timeout time.Duration,
) (ServerReach, error) {
	each := min(max(timeout, minProbeTimeout), maxProbeTimeout)
	beside := probedBeside()
	var reach ServerReach
	if len(doors) > 0 {
		answers, err := xray.Knock(ctx, doors[:min(len(doors), mostDoors)], each, beside)
		if err != nil {
			return reach, err
		}
		reach.Doors = answers
	}
	if len(document) == 0 {
		return reach, nil
	}
	greeting, err := xray.Greet(ctx, document, each, beside)
	switch {
	case errors.Is(err, xray.ErrNoGreeting):
		return reach, nil
	case errors.Is(err, xray.ErrInvalidConfig):
		return reach, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	reach.Greeting = greeting
	return reach, err
}
