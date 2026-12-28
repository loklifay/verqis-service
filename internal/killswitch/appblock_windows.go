package killswitch

import "verqis-service/internal/wfp"

// wfpAppBlockSet is a dynamic set in a sublayer of its own, the new one in
// before the old one goes.
type wfpAppBlockSet struct {
	engine *wfp.Engine
}

func newAppBlockSet(ProgramMarker) appBlockSet { return &wfpAppBlockSet{} }

func (s *wfpAppBlockSet) install(plan []blockFilter) (int, error) {
	sublayer, err := newSublayerKey()
	if err != nil {
		return 0, err
	}
	named := 0
	engine, err := installDynamicSet("Verqis app block",
		"Keeps the programs without internet off every network",
		wfp.Sublayer{
			Key:         sublayer,
			Name:        "Verqis-App-Block-Sublayer",
			Description: "Blocks the programs the person chose to keep offline",
		},
		func(engine *wfp.Engine, application *wfp.AppID) error {
			return addAll(engine, plan, application, lifetime{sublayer: sublayer, named: &named})
		})
	if err != nil {
		return 0, err
	}
	previous := s.engine
	s.engine = engine
	previous.Close()
	return named, nil
}

// refused counts nothing: WFP keeps no count per filter, and its net events are
// an option of the whole engine.
func (*wfpAppBlockSet) refused() (int64, bool) { return 0, false }

func (s *wfpAppBlockSet) release() error {
	s.engine.Close()
	s.engine = nil
	return nil
}
