package tunnel

import (
	"net/netip"
	"testing"

	"verqis-service/internal/route"
)

// sampleOf is a reading after [packets] tunnel datagrams each way that the
// engine counted as [engine] bytes, on a link that carried [link] bytes.
func sampleOf(link uint32, physical, engine, packets uint64) linkSample {
	return linkSample{
		link:           link,
		physical:       route.Counters{ReceivedBytes: physical, SentBytes: physical},
		tunnel:         route.Counters{ReceivedPackets: packets, SentPackets: packets},
		engineReceived: engine,
		engineSent:     engine,
	}
}

func TestBypassMeterTakesTheTunnelOutOfTheLink(t *testing.T) {
	var meter bypassMeter
	meter.add(sampleOf(7, 1_000, 500, 10))

	received, sent := meter.add(sampleOf(7, 1_000+100_000+10*42, 500+60_000, 20))

	if received != 40_000 || sent != 40_000 {
		t.Fatalf("past the tunnel %d/%d, want 40000 each way", received, sent)
	}
}

func TestBypassMeterIsNothingWhileOnlyTheTunnelMoves(t *testing.T) {
	var meter bypassMeter
	meter.add(sampleOf(7, 0, 0, 0))

	received, _ := meter.add(sampleOf(7, 60_000+100*42, 60_000+100*8, 100))

	if received != 0 {
		t.Fatalf("past the tunnel %d, want 0: padding is not counted in", received)
	}
}

func TestBypassMeterKeepsWhatAnEarlierLinkCarried(t *testing.T) {
	var meter bypassMeter
	meter.add(sampleOf(7, 0, 0, 0))
	meter.add(sampleOf(7, 5_000, 0, 0))

	meter.add(sampleOf(9, 900_000, 0, 0))
	received, _ := meter.add(sampleOf(9, 902_000, 0, 0))

	if received != 7_000 {
		t.Fatalf("past the tunnel %d, want 7000 over both links", received)
	}
}

func TestBypassMeterNeverGoesBack(t *testing.T) {
	var meter bypassMeter
	meter.add(sampleOf(7, 0, 0, 0))
	first, _ := meter.add(sampleOf(7, 5_000, 0, 0))

	// The engine counted a burst the link had not yet reported.
	later, _ := meter.add(sampleOf(7, 5_100, 4_000, 0))

	if first != 5_000 || later != 5_000 {
		t.Fatalf("past the tunnel %d then %d, want 5000 both times", first, later)
	}
}

func TestBypassMeterStartsAgainWhenAnAdapterIsReset(t *testing.T) {
	var meter bypassMeter
	meter.add(sampleOf(7, 0, 0, 0))
	meter.add(sampleOf(7, 3_000, 0, 0))

	meter.add(sampleOf(7, 10, 0, 0))
	received, _ := meter.add(sampleOf(7, 1_010, 0, 0))

	if received != 4_000 {
		t.Fatalf("past the tunnel %d, want 4000 across the reset", received)
	}
}

func TestBypassMeterWeighsEachFamilyOnlyOverItsOwnStretch(t *testing.T) {
	inFamily := func(sample linkSample, ipv6 bool) linkSample {
		sample.ipv6 = ipv6
		return sample
	}
	var meter bypassMeter
	meter.add(inFamily(sampleOf(7, 0, 0, 0), true))
	meter.add(inFamily(sampleOf(7, 60_000+100*62, 60_000, 100), true))

	received, _ := meter.add(inFamily(sampleOf(7, 120_000+100*62+100*42, 120_000, 200), false))

	if received != 0 {
		t.Fatalf("past the tunnel %d, want 0: the IPv6 datagrams were weighed as IPv4", received)
	}
}

func TestDatagramOverheadFollowsTheFamily(t *testing.T) {
	if datagramOverhead(false) != 42 || datagramOverhead(true) != 62 {
		t.Fatalf("overhead %d/%d, want 42/62", datagramOverhead(false), datagramOverhead(true))
	}
}

func TestBypassIsNotReadWhereTheInterfacesCannotBeCounted(t *testing.T) {
	if route.ReadsInterfaceCounters {
		t.Skip("the interfaces are counted here")
	}
	reads := 0
	readLink = func(uint64, netip.Addr) (linkSample, bool) {
		reads++
		return linkSample{}, false
	}
	t.Cleanup(func() { readLink = readLinkSample })

	statistics := Statistics{Endpoint: netip.MustParseAddrPort("203.0.113.1:51820")}
	measureBypass(&bypassMeter{}, &statistics, 1)
	if reads != 0 {
		t.Errorf("the link was read %d times for an estimate this platform cannot make", reads)
	}
}

func TestBypassIsReadOnlyForAnEndpointAndATunnelAdapter(t *testing.T) {
	if !route.ReadsInterfaceCounters {
		t.Skip("the interfaces are not counted here")
	}
	t.Cleanup(func() { readLink = readLinkSample })
	for name, test := range map[string]struct {
		endpoint string
		tunnel   uint64
		reads    int
	}{
		"both known":        {"203.0.113.1:51820", 7, 1},
		"no endpoint":       {"", 7, 0},
		"no tunnel adapter": {"203.0.113.1:51820", 0, 0},
	} {
		reads := 0
		readLink = func(uint64, netip.Addr) (linkSample, bool) {
			reads++
			return linkSample{}, false
		}
		var statistics Statistics
		if test.endpoint != "" {
			statistics.Endpoint = netip.MustParseAddrPort(test.endpoint)
		}

		measureBypass(&bypassMeter{}, &statistics, test.tunnel)

		if reads != test.reads {
			t.Errorf("%s: the link was read %d times, want %d", name, reads, test.reads)
		}
	}
}
