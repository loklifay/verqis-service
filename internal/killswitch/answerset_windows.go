package killswitch

import (
	"net/netip"

	"golang.org/x/sys/windows"

	"verqis-service/internal/logging"
	"verqis-service/internal/wfp"
)

// answerSet holds the permits of an [answerBook] in the sublayer of the block they open,
// as a block in one sublayer beats a permit in any other. In a soft set they live in its
// engine, beside a persistent set in a dynamic session of their own. The caller orders every call.
type answerSet struct {
	engine *wfp.Engine

	// owned: the engine is the set's own, a borrowed one is closed by its set.
	owned    bool
	sublayer windows.GUID

	// keys are every filter standing for the book, loose ones included.
	keys  []windows.GUID
	loose int
}

func (s *answerSet) running() bool { return s.engine != nil }

// adopt takes [engine], which already holds the book under [keys], and closes
// the set's own engine before it.
func (s *answerSet) adopt(engine *wfp.Engine, owned bool, sublayer windows.GUID, keys []windows.GUID) {
	previous := s.engine
	closePrevious := s.owned && previous != engine
	s.engine, s.owned, s.sublayer, s.keys, s.loose = engine, owned, sublayer, keys, 0
	if closePrevious {
		previous.Close()
	}
}

// add puts one destination of [book] in, merging the loose ones into groups
// once there are enough of them. Without an engine it does nothing.
func (s *answerSet) add(destination netip.Prefix, book answerBook) error {
	if s.engine == nil {
		return nil
	}
	var keys []windows.GUID
	if err := s.engine.InTransaction(func() error {
		var err error
		keys, err = addKeyed(s.engine, answerPermits([]netip.Prefix{destination}), nil, lifetime{sublayer: s.sublayer}, true)
		return err
	}); err != nil {
		return err
	}
	s.keys = append(s.keys, keys...)
	s.loose++
	if s.loose%groupedDestinations == 0 {
		if err := s.rebuild(book.sorted()); err != nil {
			logging.Printf("kill switch: %d answered destinations stay loose: %v", s.loose, err)
		}
	}
	return nil
}

// rebuild swaps every filter for the groups of [answered] in one transaction,
// so nothing that stays is blocked in between.
func (s *answerSet) rebuild(answered []netip.Prefix) error {
	if s.engine == nil {
		return nil
	}
	var keys []windows.GUID
	err := s.engine.InTransaction(func() error {
		var err error
		if keys, err = addKeyed(s.engine, answerPermits(answered), nil, lifetime{sublayer: s.sublayer}, true); err != nil {
			return err
		}
		for _, key := range s.keys {
			if err := s.engine.DeleteFilter(key); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.keys, s.loose = keys, 0
	return nil
}

// drop forgets the engine, closing it when it is the set's own.
func (s *answerSet) drop() {
	if s.owned {
		s.engine.Close()
	}
	*s = answerSet{}
}
