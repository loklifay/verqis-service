package killswitch

import (
	"net/netip"
	"testing"
	"time"

	"github.com/google/nftables"

	"verqis-service/internal/flowcond"
)

// takeTable deletes a table whole, as `nft flush ruleset` does.
func takeTable(t *testing.T, name string) {
	t.Helper()
	connection, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	connection.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: name})
	if err := connection.Flush(); err != nil {
		t.Fatal(err)
	}
}

func TestTheSetsOfASessionStandAgainAfterAFlush(t *testing.T) {
	stage(t)
	var names DNSGuard
	if err := names.Protect([]netip.Addr{netip.MustParseAddr("10.8.1.1")}, nil, nil, false, always); err != nil {
		t.Fatal(err)
	}
	defer names.Release()
	var refusals RefusalGuard
	if err := refusals.start(ruleRefusals, Refusals{}, false); err != nil {
		t.Fatal(err)
	}
	defer refusals.Release()
	if err := refusals.Refuse(netip.MustParsePrefix("192.0.2.2/32"), flowcond.Condition{}); err != nil {
		t.Fatal(err)
	}

	takeTable(t, nftTable)
	if !send(t, false) || !sendTo(t, false, dnsPort) {
		t.Fatal("the flush left something standing: the test proves nothing")
	}
	RestandSets()

	if sendTo(t, false, dnsPort) {
		t.Error("a name still leaves past the tunnel")
	}
	if send(t, false) {
		t.Error("an address refused by an answer is still open")
	}
}

func TestAReleasedSetIsNotLaidAgain(t *testing.T) {
	stage(t)
	var names DNSGuard
	if err := names.Protect([]netip.Addr{netip.MustParseAddr("10.8.1.1")}, nil, nil, false, always); err != nil {
		t.Fatal(err)
	}
	names.Release()

	RestandSets()

	if guard := (&nftSet{name: dnsGuardSet}); guard.mustStand(t) != 0 {
		t.Error("the guard of a session that is over stands again")
	}
}

func TestADeletionFromOurTablesAloneIsHeard(t *testing.T) {
	stage(t)
	other, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	other.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "another"})
	if err := other.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := killSwitchSet.install(rulesOf(planFilters(Plan{Blocking: true}, nil, nil))); err != nil {
		t.Fatal(err)
	}
	heard := make(chan struct{}, 64)
	stop, err := WatchDeletions(func() { heard <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	takeTable(t, "another")
	select {
	case <-heard:
		t.Error("a table of another program was taken for ours")
	case <-time.After(200 * time.Millisecond):
	}

	takeTable(t, nftTable)
	select {
	case <-heard:
	case <-time.After(5 * time.Second):
		t.Error("the deletion of our table was not heard")
	}
}
