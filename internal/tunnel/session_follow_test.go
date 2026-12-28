package tunnel

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// sizingCarrier is a running engine whose uplink answers as [follows] says, one entry per reading.
type sizingCarrier struct {
	carrier
	mutex   sync.Mutex
	at      []time.Time
	follows []followed

	config  *wgConfig
	resized []uint16
	refuses bool
	failure error
	guessed bool
}

type followed struct {
	restart bool
	err     error
}

func (s *sizingCarrier) followUplink() (bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	answer := s.follows[min(len(s.at), len(s.follows)-1)]
	s.at = append(s.at, time.Now())
	return answer.restart, answer.err
}

func (s *sizingCarrier) current() *wgConfig { return s.config }
func (s *sizingCarrier) sizeGuessed() bool  { return s.guessed }

func (s *sizingCarrier) resize(mtu uint16) (bool, error) {
	if s.refuses || s.failure != nil {
		return false, s.failure
	}
	s.resized = append(s.resized, mtu)
	return true, nil
}

func (s *sizingCarrier) waits(since time.Time) []time.Duration {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	var waits []time.Duration
	for _, at := range s.at {
		waits = append(waits, at.Sub(since))
	}
	return waits
}

var unread = followed{err: errUplinkUnread}

func TestAnUplinkThatWouldNotReadIsReadAgainByItself(t *testing.T) {
	const second = time.Second
	for _, test := range []struct {
		name    string
		follows []followed
		restart bool
		waits   []time.Duration
	}{
		{"it reads at once", []followed{{}}, false, []time.Duration{0}},
		{"it reads the second time", []followed{unread, {}}, false, []time.Duration{0, 5 * second}},
		{"the size does not go in twice", []followed{{err: errors.New("refused")}, unread, {}}, false,
			[]time.Duration{0, 5 * second, 15 * second}},
		{"it never reads", []followed{unread}, false, []time.Duration{0, 5 * second, 15 * second, 35 * second,
			75 * second, 155 * second, 315 * second, 615 * second, 915 * second}},
		{"only a restart follows it", []followed{unread, {restart: true}}, true, []time.Duration{0, 5 * second}},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				engine := &sizingCarrier{follows: test.follows}
				restarts := 0
				controller := &Controller{generation: 1, carrier: engine, OnUplinkOutgrown: func() bool {
					restarts++
					return true
				}}
				started := time.Now()

				if controller.fitToUplink() {
					t.Error("the first reading asked for a restart")
				}
				time.Sleep(time.Hour)
				synctest.Wait()

				if waits := engine.waits(started); !slices.Equal(waits, test.waits) {
					t.Errorf("the uplink was read after %v, want %v", waits, test.waits)
				}
				if (restarts == 1) != test.restart || restarts > 1 {
					t.Errorf("%d restarts asked for", restarts)
				}
			})
		})
	}
}

func TestARestartRefusedForNowIsAskedForAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		asked := 0
		controller := &Controller{generation: 1, OnUplinkOutgrown: func() bool {
			asked++
			return asked == 2
		}, carrier: &sizingCarrier{follows: []followed{unread, {restart: true}}}}

		controller.fitToUplink()
		time.Sleep(time.Hour)
		synctest.Wait()

		if asked != 2 {
			t.Errorf("the restart was asked for %d times, want 2", asked)
		}
	})
}

func TestTheUplinkOfASessionLeftBehindIsNotReadAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		engine := &sizingCarrier{follows: []followed{unread}}
		controller := &Controller{generation: 1, carrier: engine}

		controller.fitToUplink()
		controller.mutex.Lock()
		controller.nextGenerationLocked()
		controller.mutex.Unlock()
		time.Sleep(time.Hour)
		synctest.Wait()

		if len(engine.at) != 1 {
			t.Errorf("the uplink was read %d times, want once before the stop", len(engine.at))
		}
	})
}

func TestASessionSizedWithoutItsUplinkFollowsItLater(t *testing.T) {
	for name, guessed := range map[string]bool{"guessed": true, "measured": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				engine := &sizingCarrier{follows: []followed{{}}, guessed: guessed}
				controller := &Controller{generation: 1, carrier: engine}

				controller.oweGuessedSize(1)
				time.Sleep(time.Hour)
				synctest.Wait()

				if read := len(engine.at) == 1; read != guessed {
					t.Errorf("the uplink was read %d times", len(engine.at))
				}
			})
		})
	}
}

func TestTheSizeAloneIsTakenWithoutThePeer(t *testing.T) {
	const named = `"mtu": "1376",`
	for _, test := range []struct {
		name          string
		running, next string
		engine        *sizingCarrier
		want          LiveAnswer
		fails         bool
		resized       []uint16
	}{
		{"left to the uplink", awgClientJSON(), awgClientJSON(named, ""), &sizingCarrier{},
			LiveAnswer{Applied: true}, false, []uint16{0}},
		{"named", awgClientJSON(named, ""), awgClientJSON(named, `"mtu": "1280",`), &sizingCarrier{},
			LiveAnswer{Applied: true}, false, []uint16{1280}},
		{"refused by the adapter", awgClientJSON(), awgClientJSON(named, ""), &sizingCarrier{failure: errors.New("refused")},
			LiveAnswer{}, true, nil},
		{"with a hop of another size", awgClientJSON(), awgClientJSON(named, ""), &sizingCarrier{refuses: true},
			waits(WaitsServer), false, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			controller := &Controller{generation: 1, carrier: test.engine, uapiRequests: make(chan *uapiRequest, 1)}
			change, live := liveChangeBetween(mustDecode(t, []byte(test.running)), mustDecode(t, []byte(test.next)))
			if !live || change != (liveChange{size: true}) {
				t.Fatalf("the change reads as %+v, %v", change, live)
			}

			answer, err := controller.reconfigure(context.Background(), []byte(test.next), change)

			if answer != test.want || (err != nil) != test.fails {
				t.Errorf("answered %+v, %v; want %+v", answer, err, test.want)
			}
			if !slices.Equal(test.engine.resized, test.resized) {
				t.Errorf("resized to %v, want %v", test.engine.resized, test.resized)
			}
			if len(controller.uapiRequests) != 0 {
				t.Error("the peer was set again")
			}
		})
	}
}

func TestCoverStaysWithinASessionThatShrank(t *testing.T) {
	controller, source := coveringController(1)
	controller.carrier = &sizingCarrier{}
	port := &coverPort{asked: make(chan struct{}, 1)}
	session := newCoverSession(coverPlan(), port, source, controller.coverProfile.Targets)
	session.mtu = 9000
	controller.cover.Store(session)

	if taken, err := controller.resize(1, 1280); !taken || err != nil {
		t.Fatalf("resize = %v, %v", taken, err)
	}

	if want, _ := port.MTU(false); session.mtu != want {
		t.Errorf("cover is capped at %d, want the adapter's %d", session.mtu, want)
	}
	if controller.cover.Load() != session {
		t.Error("cover was raised again")
	}
}
