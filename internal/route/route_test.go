package route

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestOnlyWhatMovedIsLaidOrTakenBack(t *testing.T) {
	fresh, stale := Difference(
		[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.0/24")},
		[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("198.51.100.0/24")},
	)

	if !slices.Equal(fresh, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}) {
		t.Errorf("laid %v", fresh)
	}
	if !slices.Equal(stale, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) {
		t.Errorf("taken back %v", stale)
	}
}

func TestADifferenceKeepsTheOrderItWasGiven(t *testing.T) {
	tests := []struct {
		name               string
		held, wanted       []int
		wantFresh, wantOld []int
	}{
		{name: "nothing on either side"},
		{name: "the same set", held: []int{3, 1, 2}, wanted: []int{1, 2, 3}},
		{name: "all new", wanted: []int{3, 1, 2}, wantFresh: []int{3, 1, 2}},
		{name: "all gone", held: []int{3, 1, 2}, wantOld: []int{3, 1, 2}},
		{name: "a repeat is no change", held: []int{1, 1}, wanted: []int{1}},
		{name: "both ways", held: []int{5, 4, 3}, wanted: []int{3, 2, 1}, wantFresh: []int{2, 1}, wantOld: []int{5, 4}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fresh, stale := Difference(test.held, test.wanted)
			if !slices.Equal(fresh, test.wantFresh) {
				t.Errorf("fresh = %v, want %v", fresh, test.wantFresh)
			}
			if !slices.Equal(stale, test.wantOld) {
				t.Errorf("stale = %v, want %v", stale, test.wantOld)
			}
		})
	}
}

func TestTheSizeEveryFamilyTakesIsTheSmallerOneRead(t *testing.T) {
	for _, tc := range []struct {
		sizes Sizes
		want  int
	}{
		{Sizes{IPv4: 1420, IPv6: 1400}, 1400},
		{Sizes{IPv4: 1380, IPv6: 1420}, 1380},
		{Sizes{IPv4: 1420}, 1420},
		{Sizes{IPv6: 1280}, 1280},
		{Sizes{}, 0},
	} {
		if got := tc.sizes.Smaller(); got != tc.want {
			t.Errorf("%+v: %d, want %d", tc.sizes, got, tc.want)
		}
	}
}

func TestASetStopsWhereItsSessionEnded(t *testing.T) {
	items := make([]int, abortCheckEvery+2)
	for index := range items {
		items[index] = index
	}
	for _, test := range []struct {
		name     string
		checks   int
		wantLaid int
	}{
		{"before the first item", 0, 0},
		{"before the second batch", 1, abortCheckEvery},
	} {
		t.Run(test.name, func(t *testing.T) {
			checks := 0
			current := func() bool { checks++; return checks <= test.checks }

			laid, untried, err := layEach(items, current, func(int) error { return nil })

			if !errors.Is(err, ErrSessionEnded) || laid != test.wantLaid {
				t.Errorf("%d laid with %v, want %d and %v", laid, err, test.wantLaid, ErrSessionEnded)
			}
			if !slices.Equal(untried, items[test.wantLaid:]) {
				t.Errorf("%d items left untried, want %d", len(untried), len(items)-test.wantLaid)
			}
		})
	}
}

func TestASetReportsItsFirstFailuresAndCountsTheRest(t *testing.T) {
	refused := errors.New("refused")
	items := make([]int, keptFailures+3)

	added := 0
	laid, untried, err := layEach(items, nil, func(int) error {
		added++
		if added == 1 {
			return nil
		}
		return refused
	})

	if laid != 1 || len(untried) != 0 || !errors.Is(err, refused) {
		t.Errorf("%d laid, %d untried, %v", laid, len(untried), err)
	}
	if want := strings.Repeat("refused\n", keptFailures) + "and 2 more like it"; err.Error() != want {
		t.Errorf("reported %q, want %q", err, want)
	}
}
