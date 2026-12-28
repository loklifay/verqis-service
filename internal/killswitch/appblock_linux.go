package killswitch

import (
	"errors"
	"reflect"
)

var errNoMarker = errors.New("nothing marks the programs")

// nftAppBlockSet drops by the mark the marker gives the programs' sockets, the
// rules in before any socket carries it. The rules name no program, so a new
// list leaves them, and their count, standing.
type nftAppBlockSet struct {
	set    nftSet
	marker ProgramMarker
	rules  []nftRule
}

func newAppBlockSet(marker ProgramMarker) appBlockSet {
	return &nftAppBlockSet{set: nftSet{name: "appblock", everyPacket: true, counted: true}, marker: marker}
}

func (s *nftAppBlockSet) install(plan []blockFilter) (int, error) {
	if s.marker == nil {
		return 0, errNoMarker
	}
	rules := rulesOf(plan)
	if !reflect.DeepEqual(rules, s.rules) {
		if err := s.set.install(rules); err != nil {
			return 0, err
		}
		s.rules = rules
	}
	return s.marker.Block(blockedPrograms(plan))
}

func (s *nftAppBlockSet) refused() (int64, bool) {
	dropped, err := s.set.dropped()
	return dropped, err == nil
}

func (s *nftAppBlockSet) release() error {
	if s.marker != nil {
		if _, err := s.marker.Block(nil); err != nil {
			return err
		}
	}
	s.rules = nil
	return s.set.remove()
}
