package route

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"verqis.local/netkit/serverdns"
)

// A literal must not reach a resolver, which a strict kill switch may have closed.
func TestResolveHostTakesLiteralsAsTheyAre(t *testing.T) {
	cases := map[string]string{
		"1.2.3.4":          "1.2.3.4",
		"  198.51.100.7  ": "198.51.100.7",
		"2001:db8::1":      "2001:db8::1",
		"\t2001:db8::1\n":  "2001:db8::1",
		"255.255.255.255":  "255.255.255.255",

		"::ffff:192.0.2.1": "192.0.2.1",
	}
	for input, want := range cases {
		addresses, err := ResolveHost(context.Background(), input)
		if err != nil {
			t.Errorf("%q: %v", input, err)
			continue
		}
		if len(addresses) != 1 || addresses[0].String() != want {
			t.Errorf("%q resolved to %v, want %s", input, addresses, want)
		}
	}
}

func TestResolveHostUnmapsWhatItLooksUp(t *testing.T) {
	addresses, err := ResolveHost(context.Background(), "localhost")
	if err != nil {
		t.Skipf("localhost does not resolve on this machine: %v", err)
	}
	for _, address := range addresses {
		if !address.IsLoopback() {
			t.Errorf("localhost resolved to %v", address)
		}
		if address.Is4In6() {
			t.Errorf("%v is still in its mapped form", address)
		}
	}
}

func TestResolveHostReportsWhatItCannotFind(t *testing.T) {
	if addresses, err := ResolveHost(context.Background(), ""); err == nil {
		t.Errorf("an empty host resolved to %v", addresses)
	}
}

func TestTheFamilyThatLeavesTheMachineIsPreferred(t *testing.T) {
	v6 := netip.MustParseAddr("2001:db8::1")
	v4 := netip.MustParseAddr("198.51.100.7")
	spare := netip.MustParseAddr("198.51.100.8")
	cases := []struct {
		name         string
		found        []netip.Addr
		hasV4, hasV6 bool
		want         []netip.Addr
	}{
		{"an AAAA first on a network without IPv6", []netip.Addr{v6, v4, spare}, true, false, []netip.Addr{v4, spare, v6}},
		{"an A first on a network with only IPv6 out", []netip.Addr{v4, v6, spare}, false, true, []netip.Addr{v6, v4, spare}},
		{"both families out", []netip.Addr{v6, v4}, true, true, []netip.Addr{v4, v6}},
		{"no way out known", []netip.Addr{v6, v4}, false, false, []netip.Addr{v4, v6}},
		{"a mapped address", []netip.Addr{netip.AddrFrom16(v4.As16())}, true, false, []netip.Addr{v4}},
		{"an address answered twice", []netip.Addr{v4, netip.AddrFrom16(v4.As16())}, true, false, []netip.Addr{v4}},
	}
	for _, item := range cases {
		if got := preferred(item.found, item.hasV4, item.hasV6); !slices.Equal(got, item.want) {
			t.Errorf("%s: %v, want %v", item.name, got, item.want)
		}
	}
	if got := preferred(nil, true, true); len(got) != 0 {
		t.Errorf("an empty answer gave %v", got)
	}
}

func TestALookupReadsTheUplinksOnceUntilADialFails(t *testing.T) {
	reads := 0
	ways := &uplinks{read: func() (Gateway, Gateway) {
		reads++
		return Gateway{LUID: 1, Index: 4}, Gateway{LUID: 2, Index: 6}
	}}

	for _, address := range []string{"198.51.100.7", "2001:db8::7", "203.0.113.9", "2001:db8::9"} {
		ways.index(netip.MustParseAddr(address))
	}
	if reads != 1 {
		t.Fatalf("read %d times for four dials, want once", reads)
	}
	ways.failed()

	if got := ways.index(netip.MustParseAddr("2001:db8::7")); got != 6 || reads != 2 {
		t.Errorf("after a failed dial: interface %d, read %d times; want 6, read again", got, reads)
	}
}

func TestAFamilyWithoutADefaultRouteIsOneTheLookupCannotUse(t *testing.T) {
	for _, tc := range []struct {
		v4, v6 Gateway
		want   serverdns.Families
	}{
		{Gateway{LUID: 1}, Gateway{}, serverdns.Families{IPv4: true}},
		{Gateway{}, Gateway{LUID: 2}, serverdns.Families{IPv6: true}},
		{Gateway{LUID: 1}, Gateway{LUID: 2}, serverdns.Families{IPv4: true, IPv6: true}},
		{Gateway{}, Gateway{}, serverdns.Families{}},
	} {
		ways := &uplinks{read: func() (Gateway, Gateway) { return tc.v4, tc.v6 }}
		if got := ways.families(); got != tc.want {
			t.Errorf("routes %v/%v: got %+v, want %+v", tc.v4.Found(), tc.v6.Found(), got, tc.want)
		}
	}
}

func TestAnAnswerAheadIsTakenOnceByTheSameQuestionOnTheSameNetwork(t *testing.T) {
	home := Gateway{LUID: 7, NextHop: netip.MustParseAddr("192.168.1.1")}
	cafe := Gateway{LUID: 7, NextHop: netip.MustParseAddr("10.0.0.1")}
	six := Gateway{LUID: 7, NextHop: netip.MustParseAddr("fe80::1")}
	found := []netip.Addr{netip.MustParseAddr("203.0.113.7")}
	named := []string{"tls://9.9.9.9"}
	for _, test := range []struct {
		name   string
		v4, v6 Gateway
		host   string
		named  []string
		after  time.Duration
		taken  bool
	}{
		{"the same question", home, Gateway{}, "vpn.example", named, time.Second, true},
		{"another metric", Gateway{LUID: 7, NextHop: home.NextHop, Metric: 90}, Gateway{}, "vpn.example", named, time.Second, true},
		{"another name", home, Gateway{}, "other.example", named, time.Second, false},
		{"other resolvers", home, Gateway{}, "vpn.example", nil, time.Second, false},
		{"another network", cafe, Gateway{}, "vpn.example", named, time.Second, false},
		{"another family", home, six, "vpn.example", named, time.Second, false},
		{"no way out read", Gateway{}, Gateway{}, "vpn.example", named, time.Second, false},
		{"a while later", home, Gateway{}, "vpn.example", named, aheadLasts, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				answers := &answerAhead{read: func() (Gateway, Gateway) { return test.v4, test.v6 }}
				answers.keep("vpn.example", named, found, &uplinks{known: true, v4: home})
				time.Sleep(test.after)

				if got := answers.take(test.host, test.named); test.taken != slices.Equal(got, found) {
					t.Errorf("took %v, want it taken: %v", got, test.taken)
				}
				if got := answers.take(test.host, test.named); got != nil {
					t.Errorf("took %v a second time", got)
				}
			})
		})
	}
}
