package tunnel

import (
	"net/netip"
	"slices"
	"testing"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/route"
)

func TestTheBypassSetIsTheLocalNetworkOfItsSession(t *testing.T) {
	raw := []byte(`{"bypassLocalNetwork":true,"localNetworks":["192.168.0.0/16","203.0.113.0/24"]}`)

	got := sessionLocalNetworks(raw)

	want := []netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("203.0.113.0/24"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the local network reads %v, want %v", got, want)
	}
}

// Without the bypass the client names no set, and the machine is still on a
// network that can reach it.
func TestASessionWithoutTheBypassCountsTheBuiltInScopes(t *testing.T) {
	for _, raw := range []string{`{"bypassLocalNetwork":false}`, `not json`} {
		if got := sessionLocalNetworks([]byte(raw)); !slices.Equal(got, route.LocalScopes()) {
			t.Errorf("%s reads %v", raw, got)
		}
	}
}

func TestAnInvisibilityWishThatCouldNotBeWrittenIsWrittenOnceItCan(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	manager.invisibilityWrites.Pace = quickRetry
	manager.SetInvisibility(true)
	unblock := blockPath(t, invisibilityPath(data))

	manager.SetInvisibility(false)
	unblock()

	waitFor(t, "the wish written down", func() bool {
		saved, err := jsonstore.Read[persistedInvisibility](invisibilityPath(data))
		return err == nil && !saved.Enabled
	})
	next := managerOver(t, data, &recordingFilters{})
	next.RestoreInvisibility()
	if next.invisibility.Wanted() {
		t.Error("the next run restored the wish the client took back")
	}
}

// unreadInvisibility is the service starting again over a wish that would not
// read, answering the read owed for later, with the wish put back.
func unreadInvisibility(t *testing.T) (*Manager, func() bool) {
	t.Helper()
	manager, data := managerWithOwnStores(t)
	manager.SetInvisibility(true)
	waitFor(t, "the wish written down", func() bool { return !manager.invisibilityWrites.Owed() })
	next := managerOver(t, data, &recordingFilters{})
	var reread func() bool
	next.reread = func(read func() bool) { reread = read }
	unblock := blockPath(t, invisibilityPath(data))
	next.RestoreInvisibility()
	if reread == nil {
		t.Fatal("nothing is going to read the wish again")
	}
	unblock()
	return next, reread
}

func TestAnInvisibilityWishThatWouldNotReadIsTakenOnceItReads(t *testing.T) {
	next, reread := unreadInvisibility(t)
	if next.invisibility.Wanted() {
		t.Fatal("a wish that would not read was taken")
	}

	if !reread() {
		t.Fatal("a wish that reads was asked for again")
	}
	if !next.invisibility.Wanted() {
		t.Error("the wish read late was not taken")
	}
}

func TestAnInvisibilityWishTheClientStatesWinsOverOneReadLate(t *testing.T) {
	next, reread := unreadInvisibility(t)

	next.SetInvisibility(false)
	waitFor(t, "the client's wish written down", func() bool { return !next.invisibilityWrites.Owed() })
	if err := jsonstore.Save(next.invisibilityPath, persistedInvisibility{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	reread()

	if next.invisibility.Wanted() {
		t.Error("a wish read late overrode the client's")
	}
}
