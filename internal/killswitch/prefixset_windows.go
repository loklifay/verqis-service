package killswitch

import (
	"sync"

	"golang.org/x/sys/windows"

	"verqis-service/internal/logging"
	"verqis-service/internal/wfp"
)

// prefixSet is a dynamic set that grows by one destination at a time and goes
// with its session: the tunnel gate by prefix, the refusals by prefix and condition.
type prefixSet[K comparable] struct {
	mutex    sync.Mutex
	engine   *wfp.Engine
	sublayer windows.GUID
	held     map[K]struct{}

	// loose are the destinations added since the last group, ungrouped says a failed merge is logged.
	loose     []K
	looseKeys []windows.GUID
	ungrouped bool
}

// replace takes [engine] for the set, holding [destinations], and closes the one
// before it after the swap, so nothing is unfiltered in between.
func (s *prefixSet[K]) replace(engine *wfp.Engine, sublayer windows.GUID, destinations []K) {
	s.mutex.Lock()
	previous := s.engine
	s.engine = engine
	s.sublayer = sublayer
	s.loose, s.looseKeys, s.ungrouped = nil, nil, false
	s.held = make(map[K]struct{}, len(destinations))
	for _, destination := range destinations {
		s.held[destination] = struct{}{}
	}
	s.mutex.Unlock()
	previous.Close()
}

// add puts the filters [plan] makes for [destination] into the open set, once per destination.
// Open is false when no set is open. [plan] gets a group of destinations when the loose ones merge.
func (s *prefixSet[K]) add(
	destination K, plan func([]K) []blockFilter,
) (open bool, err error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.engine == nil {
		return false, nil
	}
	if _, already := s.held[destination]; already {
		return true, nil
	}
	filters := plan([]K{destination})
	if len(filters) == 0 {
		return true, nil
	}
	var keys []windows.GUID
	if err := s.engine.InTransaction(func() error {
		var err error
		keys, err = addKeyed(s.engine, filters, nil, lifetime{sublayer: s.sublayer}, true)
		return err
	}); err != nil {
		return true, err
	}
	s.held[destination] = struct{}{}
	s.loose = append(s.loose, destination)
	s.looseKeys = append(s.looseKeys, keys...)
	if len(s.loose) >= groupedDestinations {
		s.groupLocked(plan)
	}
	return true, nil
}

// groupLocked replaces the loose destinations' filters with the filters of one
// group in one transaction, so none is unfiltered in between. A merge that
// fails leaves them as they were, still in force.
func (s *prefixSet[K]) groupLocked(plan func([]K) []blockFilter) {
	err := s.engine.InTransaction(func() error {
		if err := addAll(s.engine, plan(s.loose), nil, lifetime{sublayer: s.sublayer}); err != nil {
			return err
		}
		for _, key := range s.looseKeys {
			if err := s.engine.DeleteFilter(key); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if !s.ungrouped {
			s.ungrouped = true
			logging.Printf("filters: %d destinations added one by one were not merged: %v", len(s.loose), err)
		}
		return
	}
	s.loose, s.looseKeys = nil, nil
}

func (s *prefixSet[K]) running() bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.engine != nil
}

// release takes the filters down and answers how many destinations the set held, or false when none was open.
func (s *prefixSet[K]) release() (int, bool) {
	s.mutex.Lock()
	engine := s.engine
	held := len(s.held)
	s.engine = nil
	s.held = nil
	s.loose, s.looseKeys = nil, nil
	s.mutex.Unlock()

	if engine == nil {
		return 0, false
	}
	engine.Close()
	return held, true
}
