package xray

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"verqis-service/internal/route"
)

const tunnelAdapter = 55

// standingOn gives the questions of a test [uplink] past [tunnelAdapter] and the tunnel's own index with nothing left out.
func standingOn(t *testing.T, uplink uint32) {
	t.Helper()
	real := physicalInterface
	t.Cleanup(func() { physicalInterface = real })
	physicalInterface = func(exclude uint64) (route.Physical, error) {
		index := uplink
		if exclude != tunnelAdapter {
			index = 21
		}
		return route.Physical{V4: route.Gateway{LUID: uint64(index), Index: index}}, nil
	}
}

func questionGoesBy(address string) uint32 {
	if way := current.Load().pointed(); way != nil {
		return way.indexFor(address)
	}
	return 0
}

func TestQuestionsBesideATunnelShareTheWayPastIt(t *testing.T) {
	const server = "203.0.113.20:443"
	standingOn(t, 7)
	first, err := aside(tunnelAdapter)
	if err != nil {
		t.Fatal(err)
	}
	second, err := aside(tunnelAdapter)
	if err != nil {
		t.Fatal(err)
	}

	if got := questionGoesBy(server); got != 7 {
		t.Errorf("the server is asked through #%d, want #7", got)
	}
	first()
	if got := questionGoesBy(server); got != 7 {
		t.Errorf("the server is asked through #%d after the first question, want #7", got)
	}
	second()
	if current.Load() != nil {
		t.Error("the questions over left their way behind")
	}
}

func TestAQuestionBesideATunnelLeavesTheWayOfAnXraySessionAlone(t *testing.T) {
	standingOn(t, 7)
	session, err := bindOutgoingTo(&dialWay{index: 9})
	if err != nil {
		t.Fatal(err)
	}
	defer release(session)

	done, err := aside(tunnelAdapter)
	if err != nil {
		t.Fatal(err)
	}
	defer done()

	if current.Load() != session {
		t.Error("the question took the dials from the session")
	}
}

func TestAnEntranceWithNoWayPastTheTunnelGoesUnasked(t *testing.T) {
	real := physicalInterface
	t.Cleanup(func() { physicalInterface = real })
	physicalInterface = func(uint64) (route.Physical, error) { return route.Physical{}, route.ErrNoGateway }

	_, failures := ProbeAll(context.Background(),
		[][]byte{[]byte(`{"outbounds": [{"protocol": "blackhole"}]}`), []byte(`{}`)}, time.Second, 2, "", tunnelAdapter)

	if !errors.Is(failures[0], ErrStartFailed) {
		t.Errorf("err = %v, want the entrance left unasked", failures[0])
	}
	if !errors.Is(failures[1], ErrInvalidConfig) {
		t.Errorf("err = %v, want the document refused", failures[1])
	}
	if _, err := Knock(context.Background(), []string{netip.AddrPortFrom(netip.IPv6Loopback(), 1).String()}, time.Second, tunnelAdapter); !errors.Is(err, ErrStartFailed) {
		t.Errorf("err = %v, want the door left alone", err)
	}
}
