package dnsroute

import (
	"net/netip"
	"testing"
	"time"
)

func addressNumber(index int) netip.Addr {
	return netip.AddrFrom4([4]byte{10, byte(index >> 16), byte(index >> 8), byte(index)})
}

// A full cache gives up the expired addresses first and then the one that
// expires soonest, never one a program may hold longer.
func TestAFullCacheGivesUpTheSoonestToExpire(t *testing.T) {
	observer := NewObserver(NameRules(nil, DirectionTunnel), newFakeRouter(), nil, nil)
	now := time.Unix(1_000_000, 0)
	soonest := addressNumber(0)
	observer.remember(Answer{Name: "example.org", Address: soonest, TTL: time.Minute}, now)
	for index := 1; index < mostRecentAddresses; index++ {
		observer.remember(Answer{Name: "example.org", Address: addressNumber(index), TTL: time.Hour}, now)
	}

	observer.remember(Answer{Name: "example.org", Address: addressNumber(mostRecentAddresses), TTL: time.Hour}, now)

	if _, kept := observer.recent[netip.PrefixFrom(soonest, 32)]; kept {
		t.Error("the address that expires soonest was kept over a longer one")
	}
	if len(observer.recent) != mostRecentAddresses {
		t.Errorf("%d addresses kept, want %d", len(observer.recent), mostRecentAddresses)
	}

	later := now.Add(2 * time.Hour)
	observer.remember(Answer{Name: "example.org", Address: addressNumber(mostRecentAddresses + 1), TTL: time.Hour}, later)
	if len(observer.recent) != 1 {
		t.Errorf("%d addresses kept once the rest expired, want the new one alone", len(observer.recent))
	}
}

// An address answered again keeps its later expiry: an older entry for it in
// whatever orders the cache must not make it go first.
func TestAnAddressAnsweredAgainKeepsItsLaterExpiry(t *testing.T) {
	observer := NewObserver(NameRules(nil, DirectionTunnel), newFakeRouter(), nil, nil)
	now := time.Unix(1_000_000, 0)
	renewed := addressNumber(0)
	observer.remember(Answer{Name: "example.org", Address: renewed, TTL: time.Minute}, now)
	for index := 1; index < mostRecentAddresses; index++ {
		observer.remember(Answer{Name: "example.org", Address: addressNumber(index), TTL: 10 * time.Minute}, now)
	}
	observer.remember(Answer{Name: "example.org", Address: renewed, TTL: 20 * time.Minute}, now)

	observer.remember(Answer{Name: "example.org", Address: addressNumber(mostRecentAddresses), TTL: time.Hour}, now)

	if _, kept := observer.recent[netip.PrefixFrom(renewed, 32)]; !kept {
		t.Error("an address answered again was given up for its first, shorter answer")
	}
}

// An address answered again just as the expiries are rebuilt still expires:
// the rebuild must see the answer it was called for.
func TestAnAddressRenewedAtTheRebuildStillExpires(t *testing.T) {
	observer := NewObserver(NameRules(nil, DirectionTunnel), newFakeRouter(), nil, nil)
	now := time.Unix(1_000_000, 0)
	renewed := addressNumber(0)
	for rebuilt := false; !rebuilt; {
		now = now.Add(time.Second)
		before := len(observer.expiring)
		observer.remember(Answer{Name: "example.org", Address: renewed, TTL: time.Minute}, now)
		rebuilt = len(observer.expiring) <= before
	}

	observer.forgetExpired(now.Add(2 * time.Minute))

	if len(observer.recent) != 0 {
		t.Errorf("%d expired addresses kept, %d expiries left", len(observer.recent), len(observer.expiring))
	}
}

// A stream of addresses never seen before into a full cache of live ones, as
// CDN answers are.
func BenchmarkRememberingNewAddressesInAFullCache(b *testing.B) {
	observer := NewObserver(NameRules(nil, DirectionTunnel), newFakeRouter(), nil, nil)
	now := time.Unix(1_000_000, 0)
	for index := range mostRecentAddresses {
		observer.remember(Answer{Name: "example.org", Address: addressNumber(index), TTL: 30 * time.Minute}, now)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for index := range b.N {
		observer.remember(Answer{
			Name:    "cdn.example.org",
			Address: addressNumber(mostRecentAddresses + index),
			TTL:     30 * time.Minute,
		}, now.Add(time.Duration(index)*time.Millisecond))
	}
}
