package killswitch

type nftInvisibleSet struct {
	set nftSet
}

func newInvisibleSet() invisibleSet {
	return &nftInvisibleSet{set: nftSet{name: "invisible"}}
}

func (s *nftInvisibleSet) install(plan []blockFilter) error {
	return s.set.install(rulesOf(plan))
}

func (s *nftInvisibleSet) release() error { return s.set.remove() }
