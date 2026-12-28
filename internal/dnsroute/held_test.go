package dnsroute

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"verqis-service/internal/flowcond"
)

var quicFlows = flowcond.Condition{Protocol: flowcond.UDP, Ports: "443"}

func TestAHeldRuleActsWhereNoPlainValueIsMoreSpecific(t *testing.T) {
	for _, item := range []struct {
		about string
		rules []Rule
		name  string
		acts  bool
	}{
		{"alone", []Rule{
			{Kind: KindZone, Value: "youtube.com", Direction: DirectionBlock, When: quicFlows},
		}, "www.youtube.com", true},
		{"under a wider plain zone", []Rule{
			{Kind: KindZone, Value: "com", Direction: DirectionTunnel},
			{Kind: KindZone, Value: "youtube.com", Direction: DirectionBlock, When: quicFlows},
		}, "www.youtube.com", true},
		{"beside a plain rule of the same value", []Rule{
			{Kind: KindZone, Value: "youtube.com", Direction: DirectionTunnel},
			{Kind: KindZone, Value: "youtube.com", Direction: DirectionBlock, When: quicFlows},
		}, "www.youtube.com", true},
		{"over a narrower plain zone", []Rule{
			{Kind: KindZone, Value: "ru", Direction: DirectionBlock, When: quicFlows},
			{Kind: KindZone, Value: "youtube.ru", Direction: DirectionTunnel},
		}, "www.youtube.ru", false},
		{"over a narrower plain zone, a name it leaves alone", []Rule{
			{Kind: KindZone, Value: "ru", Direction: DirectionBlock, When: quicFlows},
			{Kind: KindZone, Value: "youtube.ru", Direction: DirectionTunnel},
		}, "vk.ru", true},
		{"a held name over a plain zone of the same text", []Rule{
			{Kind: KindZone, Value: "x.com", Direction: DirectionBypass},
			{Kind: KindDomain, Value: "x.com", Direction: DirectionBlock, When: quicFlows},
		}, "x.com", true},
		{"a held zone under a plain name of the same text", []Rule{
			{Kind: KindDomain, Value: "x.com", Direction: DirectionBypass},
			{Kind: KindZone, Value: "x.com", Direction: DirectionBlock, When: quicFlows},
		}, "x.com", false},
		{"a held zone over a name the plain one does not match", []Rule{
			{Kind: KindDomain, Value: "x.com", Direction: DirectionBypass},
			{Kind: KindZone, Value: "x.com", Direction: DirectionBlock, When: quicFlows},
		}, "a.x.com", true},
		{"a held expression under a plain zone", []Rule{
			{Kind: KindZone, Value: "googlevideo.com", Direction: DirectionTunnel},
			{Kind: KindRegex, Value: `googlevideo`, Direction: DirectionBlock, When: quicFlows},
		}, "r1.googlevideo.com", false},
		{"a held expression written first", []Rule{
			{Kind: KindRegex, Value: `video`, Direction: DirectionBlock, When: quicFlows},
			{Kind: KindRegex, Value: `google`, Direction: DirectionTunnel},
		}, "googlevideo.com", true},
		{"a held expression written after a plain one", []Rule{
			{Kind: KindRegex, Value: `google`, Direction: DirectionTunnel},
			{Kind: KindRegex, Value: `video`, Direction: DirectionBlock, When: quicFlows},
		}, "googlevideo.com", false},
		{"a held expression of a plain one's value", []Rule{
			{Kind: KindRegex, Value: `video`, Direction: DirectionTunnel},
			{Kind: KindRegex, Value: `video`, Direction: DirectionBlock, When: quicFlows},
		}, "googlevideo.com", true},
	} {
		rules := NameRules(item.rules, DirectionTunnel)
		if got := slices.Contains(rules.HeldFor(item.name), quicFlows); got != item.acts {
			t.Errorf("%s: the held rule acts for %s = %t, want %t", item.about, item.name, got, item.acts)
		}
	}
}

func TestAHeldRuleOverAListActsWhereNoListedValueIsMoreSpecific(t *testing.T) {
	list := listRule(t, []string{"api.example"}, []string{"cdn.example"}, DirectionTunnel)
	for _, item := range []struct {
		about string
		held  Rule
		name  string
		acts  bool
	}{
		{"a wider held zone under a listed zone", Rule{Kind: KindZone, Value: "example"}, "img.cdn.example", false},
		{"a wider held zone beside the list", Rule{Kind: KindZone, Value: "example"}, "www.example", true},
		{"a held zone of a listed zone's value", Rule{Kind: KindZone, Value: "cdn.example"}, "img.cdn.example", true},
		{"a held zone under a listed name", Rule{Kind: KindZone, Value: "api.example"}, "api.example", false},
		{"a held name of a listed name's value", Rule{Kind: KindDomain, Value: "api.example"}, "api.example", true},
		{"a held name under a listed zone", Rule{Kind: KindDomain, Value: "img.cdn.example"}, "img.cdn.example", true},
	} {
		item.held.Direction, item.held.When = DirectionBlock, quicFlows
		rules := NameRules([]Rule{list, item.held}, DirectionBypass)
		if got := slices.Contains(rules.HeldFor(item.name), quicFlows); got != item.acts {
			t.Errorf("%s: the held rule acts for %s = %t, want %t", item.about, item.name, got, item.acts)
		}
	}
}

func TestAQuestionWithoutAFlowNeverMeetsAHeldRule(t *testing.T) {
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "youtube.com", Direction: DirectionBlock, When: quicFlows},
	}, DirectionBypass)

	if direction, matched := rules.Match("www.youtube.com"); matched || direction != DirectionBypass {
		t.Errorf("the name goes %s (matched %t), want the default", direction, matched)
	}
	if !rules.AnyRefusal() || rules.Empty() {
		t.Error("a held refusal left the session without a refusal set or a resolver")
	}
	if rules.AnyBypass() || rules.AnyTunnel() {
		t.Error("a held refusal claimed a route")
	}
}

func TestAHeldRuleThatDoesNotRefuseIsDropped(t *testing.T) {
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "youtube.com", Direction: DirectionBypass, When: quicFlows},
		{Kind: KindRegex, Value: `video`, Direction: DirectionTunnel, When: quicFlows},
	}, DirectionTunnel)

	if !rules.Empty() || rules.AnyHeld() {
		t.Errorf("kept %v, want nothing", rules.List)
	}
	if direction, matched := rules.Match("www.youtube.com"); matched {
		t.Errorf("a dropped rule sends the name %s", direction)
	}
}

func TestAHeldNameIsRefusedBesideItsRoute(t *testing.T) {
	router := newFakeRouter()
	blocker := &fakeBlocker{}
	rules := NameRules([]Rule{
		{Kind: KindZone, Value: "youtube.com", Direction: DirectionBypass},
		{Kind: KindZone, Value: "youtube.com", Direction: DirectionBlock, When: quicFlows},
	}, DirectionTunnel)
	observer := NewObserver(rules, router, nil, blocker)

	answer := []Answer{{Name: "www.youtube.com", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute}}
	observer.Observe(answer)
	observer.Observe(answer)

	destination := netip.MustParsePrefix("198.51.100.7/32")
	if router.added[destination] != DirectionBypass {
		t.Errorf("the route is %v, want past the tunnel", router.added)
	}
	if len(blocker.refused) != 0 {
		t.Errorf("the whole address was refused: %v", blocker.refused)
	}
	if want := []flowcond.Refusal{{Prefix: destination, When: quicFlows}}; !slices.Equal(blocker.held, want) {
		t.Errorf("held = %v, want %v once", blocker.held, want)
	}
	if held, found := observer.HoldingOf(destination.Addr()); !found || held.Direction != DirectionBypass {
		t.Errorf("the address is held as %+v, want its route", held)
	}
}

func TestAHeldNameUnderADefaultIsRefusedWithoutARoute(t *testing.T) {
	router := newFakeRouter()
	blocker := &fakeBlocker{}
	observer := NewObserver(NameRules([]Rule{
		{Kind: KindZone, Value: "youtube.com", Direction: DirectionBlock, When: quicFlows},
	}, DirectionTunnel), router, nil, blocker)

	observer.Observe([]Answer{{Name: "youtube.com", Address: netip.MustParseAddr("2001:db8::7"), TTL: time.Minute}})

	if len(router.added) != 0 {
		t.Errorf("a held refusal laid routes %v", router.added)
	}
	want := []flowcond.Refusal{{Prefix: netip.MustParsePrefix("2001:db8::7/128"), When: quicFlows}}
	if !slices.Equal(blocker.held, want) {
		t.Errorf("held = %v, want %v", blocker.held, want)
	}
	if _, found := observer.HoldingOf(netip.MustParseAddr("2001:db8::7")); found {
		t.Error("the address is named as refused whole")
	}
}
