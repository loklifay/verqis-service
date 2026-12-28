package killswitch

import "verqis-service/internal/wfp"

// wfpInvisibleSet is a dynamic set in a sublayer of its own, where its block
// beats the kill switch's permits for the local network.
type wfpInvisibleSet struct {
	engine *wfp.Engine
}

func newInvisibleSet() invisibleSet { return &wfpInvisibleSet{} }

func (s *wfpInvisibleSet) install(plan []blockFilter) error {
	sublayer, err := newSublayerKey()
	if err != nil {
		return err
	}
	engine, err := installDynamicSet("Verqis invisibility",
		"Refuses what the local network opens toward the machine",
		wfp.Sublayer{
			Key:         sublayer,
			Name:        "Verqis-Invisibility-Sublayer",
			Description: "Keeps the machine out of reach of the local network",
		},
		func(engine *wfp.Engine, application *wfp.AppID) error {
			return addAll(engine, plan, application, lifetime{sublayer: sublayer})
		})
	if err != nil {
		return err
	}
	previous := s.engine
	s.engine = engine
	previous.Close()
	return nil
}

func (s *wfpInvisibleSet) release() error {
	s.engine.Close()
	s.engine = nil
	return nil
}
