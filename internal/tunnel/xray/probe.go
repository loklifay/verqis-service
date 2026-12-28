package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"verqis.local/xrayprobe"
)

var (
	// ErrNoAnswer is a probe that got no page back: the entrance refused, the
	// exit could not reach the page, or the time ran out.
	ErrNoAnswer = xrayprobe.ErrNoAnswer

	// ErrFrozen is an entrance whose connection stalled or was cut inside an
	// answer past the first kilobytes.
	ErrFrozen = xrayprobe.ErrFrozen
)

// Silence says why a probe got no answer in words a log may carry.
func Silence(err error) string { return xrayprobe.Silence(err) }

// ProbeAll asks each of [documents] under its own [timeout], [atOnce] at a time, and answers in their order.
// A [freezeHost] is asked past the freeze threshold. All of them go past the tunnel adapter [beside], zero
// for none.
func ProbeAll(
	ctx context.Context,
	documents [][]byte,
	timeout time.Duration,
	atOnce int,
	freezeHost string,
	beside uint64,
) ([]time.Duration, []error) {
	sanitized := make([][]byte, len(documents))
	refused := make([]error, len(documents))
	for index, raw := range documents {
		sanitized[index], refused[index] = probeDocument(raw)
	}
	done, err := aside(beside)
	if err != nil {
		for index := range refused {
			if refused[index] == nil {
				refused[index] = fmt.Errorf("%w: %v", ErrStartFailed, err)
			}
		}
		return make([]time.Duration, len(documents)), refused
	}
	defer done()
	pointAtGeoData()
	elapsed, failures := xrayprobe.ProbeAll(ctx, sanitized, timeout, atOnce, freezeHost)
	for index, err := range failures {
		switch {
		case refused[index] != nil:
			failures[index] = refused[index]
		case errors.Is(err, xrayprobe.ErrInvalidDocument):
			failures[index] = fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		case errors.Is(err, xrayprobe.ErrStartFailed):
			failures[index] = fmt.Errorf("%w: %v", ErrStartFailed, err)
		}
	}
	return elapsed, failures
}

// probeDocument is [raw] with its inbounds taken out, as a probe core takes it.
func probeDocument(raw []byte) ([]byte, error) {
	document, err := decode(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: not a JSON document", ErrInvalidConfig)
	}
	if len(list(document["outbounds"])) == 0 {
		return nil, fmt.Errorf("%w: no outbounds", ErrInvalidConfig)
	}
	return inboundless(document)
}

// inboundless is [document] encoded as a core that dials its dispatcher takes
// it, without inbounds.
func inboundless(document map[string]any) ([]byte, error) {
	if err := sanitize(document, nil); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	return encoded, nil
}
