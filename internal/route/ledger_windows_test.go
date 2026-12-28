package route

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/sparsefile"
)

// fakeTable is the machine's routing table. [refusals] deletes fail before one goes through.
type fakeTable struct {
	standing map[entry]bool
	refusals int
	removed  int
}

func newFakeTable() *fakeTable { return &fakeTable{standing: map[entry]bool{}} }

func (f *fakeTable) add(item entry, _ uint32) error {
	if f.standing[item] {
		return windows.ERROR_OBJECT_ALREADY_EXISTS
	}
	f.standing[item] = true
	return nil
}

func (f *fakeTable) remove(item entry) error {
	if f.refusals > 0 {
		f.refusals--
		return errors.New("the table is busy")
	}
	delete(f.standing, item)
	f.removed++
	return nil
}

var (
	hostRoute = entry{
		destination: netip.MustParsePrefix("198.51.100.7/32"),
		luid:        winipcfg.LUID(11),
		nextHop:     netip.MustParseAddr("192.168.1.1"),
	}
	otherHostRoute = entry{
		destination: netip.MustParsePrefix("198.51.100.8/32"),
		luid:        winipcfg.LUID(11),
		nextHop:     netip.MustParseAddr("192.168.1.1"),
	}
)

func ledgerOn(table *fakeTable, path string) *Ledger {
	return &Ledger{table: table, path: path}
}

func add(t *testing.T, ledger *Ledger, item entry) error {
	t.Helper()
	return ledger.Add(item.destination, uint64(item.luid), item.nextHop, 0)
}

func TestARestartTakesBackWhatACrashedRunLaid(t *testing.T) {
	table := newFakeTable()
	path := filepath.Join(t.TempDir(), "name-routes.json")
	if err := add(t, ledgerOn(table, path), hostRoute); err != nil {
		t.Fatalf("the route was not laid: %v", err)
	}

	ledgerOn(table, path).ClearLeftover()

	if table.standing[hostRoute] {
		t.Error("the route of the crashed run is still standing")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("the record outlived the routes it named")
	}
}

func TestARouteThatWouldNotDeleteIsTriedAgainOnTheNextChange(t *testing.T) {
	table := newFakeTable()
	ledger := ledgerOn(table, filepath.Join(t.TempDir(), "name-routes.json"))
	if err := add(t, ledger, hostRoute); err != nil {
		t.Fatalf("the route was not laid: %v", err)
	}
	table.refusals = 1

	if err := ledger.Remove(hostRoute.destination, uint64(hostRoute.luid), hostRoute.nextHop); err == nil {
		t.Fatal("a delete that failed was answered as done")
	}
	if ledger.Pending() != 1 || !table.standing[hostRoute] {
		t.Fatalf("pending %d, standing %v: the failed delete was forgotten", ledger.Pending(), table.standing[hostRoute])
	}

	if err := add(t, ledger, otherHostRoute); err != nil {
		t.Fatalf("the next route was not laid: %v", err)
	}

	if ledger.Pending() != 0 || table.standing[hostRoute] {
		t.Error("the route that would not delete was not tried again")
	}
}

func TestARouteThatWouldNotDeleteIsTriedAgainWithoutAChange(t *testing.T) {
	table := newFakeTable()
	ledger := ledgerOn(table, filepath.Join(t.TempDir(), "name-routes.json"))
	var waits []time.Duration
	var again func()
	ledger.retry.Schedule = func(wait time.Duration, retry func()) {
		waits = append(waits, wait)
		again = retry
	}
	if err := add(t, ledger, hostRoute); err != nil {
		t.Fatalf("the route was not laid: %v", err)
	}
	table.refusals = 2

	_ = ledger.Remove(hostRoute.destination, uint64(hostRoute.luid), hostRoute.nextHop)
	again()
	again()

	if ledger.Pending() != 0 || table.standing[hostRoute] {
		t.Fatalf("pending %d, standing %v: the delete was not tried again", ledger.Pending(), table.standing[hostRoute])
	}
	if !slices.Equal(waits, []time.Duration{firstStaleRetry, 2 * firstStaleRetry}) {
		t.Errorf("the tries were paced %v, want each wait twice the one before and none after", waits)
	}
}

func TestAFailedDeleteAtStartIsKeptForTheNextStart(t *testing.T) {
	table := newFakeTable()
	path := filepath.Join(t.TempDir(), "bypass.json")
	if err := add(t, ledgerOn(table, path), hostRoute); err != nil {
		t.Fatalf("the route was not laid: %v", err)
	}
	table.refusals = 1

	ledgerOn(table, path).ClearLeftover()
	if !table.standing[hostRoute] {
		t.Fatal("the stand-in did not refuse")
	}
	ledgerOn(table, path).ClearLeftover()

	if table.standing[hostRoute] {
		t.Error("a route the first start could not take back was lost to the second")
	}
}

func TestARouteThatStoodBeforeIsNeitherRecordedNorTakenBack(t *testing.T) {
	table := newFakeTable()
	table.standing[hostRoute] = true
	path := filepath.Join(t.TempDir(), "name-routes.json")

	if err := add(t, ledgerOn(table, path), hostRoute); !errors.Is(err, ErrForeign) {
		t.Fatalf("laying over a route that stood answered %v", err)
	}
	ledgerOn(table, path).ClearLeftover()

	if !table.standing[hostRoute] || table.removed != 0 {
		t.Error("a route that was not ours was taken back")
	}
}

func TestABatchTellsARouteThatStoodBeforeFromOneLaidAsOurs(t *testing.T) {
	table := newFakeTable()
	table.standing[hostRoute] = true
	path := filepath.Join(t.TempDir(), "name-routes.json")
	ledger := ledgerOn(table, path)
	routes := []HostRoute{
		{Destination: hostRoute.destination, LUID: uint64(hostRoute.luid), NextHop: hostRoute.nextHop},
		{Destination: otherHostRoute.destination, LUID: uint64(otherHostRoute.luid), NextHop: otherHostRoute.nextHop},
	}

	failed := ledger.AddAll(routes, 0)

	if len(failed) != 1 || !errors.Is(failed[routes[0]], ErrForeign) {
		t.Fatalf("the batch answered %v, want the route that stood alone refused as foreign", failed)
	}
	ledgerOn(table, path).ClearLeftover()
	if !table.standing[hostRoute] || table.standing[otherHostRoute] {
		t.Error("a restart took back the foreign route or left ours")
	}
}

func TestASetCutShortLeavesTheRoutesItNeverTriedToTheirOwners(t *testing.T) {
	table := newFakeTable()
	path := filepath.Join(t.TempDir(), "bypass.json")
	bypass := Bypass{ledger: Ledger{table: table, path: path}}
	prefixes := make([]netip.Prefix, abortCheckEvery+2)
	for index := range prefixes {
		prefixes[index] = netip.PrefixFrom(netip.AddrFrom4([4]byte{5, 8, byte(index >> 8), byte(index)}), 32)
	}
	planned, _ := planBypass(gateways(), prefixes)
	foreign := planned[len(planned)-1]
	table.standing[foreign] = true
	checks := 0
	current := func() bool {
		checks++
		return checks == 1
	}

	if _, _, err := bypass.Lay(gateways(), prefixes, current); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("the cut-short set answered %v", err)
	}
	ledgerOn(table, path).ClearLeftover()

	if !table.standing[foreign] {
		t.Error("a route that stood before the set was taken back with it")
	}
	if len(table.standing) != 1 {
		t.Errorf("%d routes stand, want only the one that was not ours", len(table.standing))
	}
}

func TestASetCutShortBeforeItsFirstRouteLaysNothing(t *testing.T) {
	table := newFakeTable()
	bypass := Bypass{ledger: Ledger{table: table}}

	_, _, err := bypass.Lay(gateways(), []netip.Prefix{netip.MustParsePrefix("5.8.0.0/16")}, func() bool { return false })

	if !errors.Is(err, ErrSessionEnded) || len(table.standing) != 0 || bypass.ledger.Pending() != 0 {
		t.Errorf("answered %v with %d routes standing and %d pending", err, len(table.standing), bypass.ledger.Pending())
	}
}

func TestARouteLaidAgainAfterAFailedDeleteIsStillOurs(t *testing.T) {
	table := newFakeTable()
	ledger := ledgerOn(table, "")
	if err := add(t, ledger, hostRoute); err != nil {
		t.Fatalf("the route was not laid: %v", err)
	}
	table.refusals = 2
	_ = ledger.Remove(hostRoute.destination, uint64(hostRoute.luid), hostRoute.nextHop)

	if err := add(t, ledger, hostRoute); err != nil {
		t.Fatalf("our own standing route was taken for somebody else's: %v", err)
	}
	if err := ledger.Remove(hostRoute.destination, uint64(hostRoute.luid), hostRoute.nextHop); err != nil {
		t.Fatalf("the route would not go: %v", err)
	}
	if table.standing[hostRoute] {
		t.Error("the route laid again was never taken back")
	}
}

func TestAStaleRangeThatWouldNotGoIsKeptForLater(t *testing.T) {
	table := newFakeTable()
	bypass := Bypass{ledger: Ledger{table: table}}
	if _, _, err := bypass.Lay(gateways(), []netip.Prefix{netip.MustParsePrefix("5.8.0.0/16")}, nil); err != nil {
		t.Fatalf("the set was not laid: %v", err)
	}
	table.refusals = 1

	if _, _, err := bypass.Lay(gateways(), []netip.Prefix{netip.MustParsePrefix("31.13.0.0/16")}, nil); err != nil {
		t.Fatalf("the next set was not laid: %v", err)
	}

	if bypass.Count() != 1 {
		t.Errorf("the set holds %d ranges, want the new one", bypass.Count())
	}
	if bypass.ledger.Pending() != 1 {
		t.Errorf("%d ranges wait to be taken back, want the old one", bypass.ledger.Pending())
	}
}

func TestARouteIsNotLaidWhenTheRecordWouldNotBeWritten(t *testing.T) {
	table := newFakeTable()
	blocker := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatalf("the stand-in for the data directory was not written: %v", err)
	}
	ledger := ledgerOn(table, filepath.Join(blocker, "bypass.json"))

	if err := add(t, ledger, hostRoute); !errors.Is(err, ErrUnrecorded) {
		t.Fatalf("laying without a record answered %v", err)
	}
	if table.standing[hostRoute] {
		t.Error("a route went in that no record would take back after a crash")
	}
}

func TestARecordThatWouldNotReadIsKeptRatherThanTakenForClean(t *testing.T) {
	table := newFakeTable()
	path := filepath.Join(t.TempDir(), "bypass.json")
	if err := os.WriteFile(path, []byte(`[{"luid":11,`), 0o600); err != nil {
		t.Fatalf("the torn record was not written: %v", err)
	}

	ledgerOn(table, path).ClearLeftover()

	kept, err := os.ReadFile(path + ".unreadable")
	if err != nil || string(kept) != `[{"luid":11,` {
		t.Errorf("the torn record was lost: %q, %v", kept, err)
	}
}

func TestARecordThatWouldNotReadIsTakenBackOnceItReads(t *testing.T) {
	table := newFakeTable()
	// Its own: other tests' ledgers leave theirs counted as laid in this process.
	earlier := entry{
		destination: netip.MustParsePrefix("203.0.113.40/32"),
		luid:        winipcfg.LUID(11),
		nextHop:     netip.MustParseAddr("192.168.1.1"),
	}
	path := filepath.Join(t.TempDir(), "bypass.json")
	table.standing[earlier] = true
	if err := jsonstore.Save(path+".held", recordOf([]entry{earlier})); err != nil {
		t.Fatal(err)
	}
	for _, blocked := range []string{path, path + ".unreadable"} {
		if err := os.MkdirAll(filepath.Join(blocked, "inside"), 0o755); err != nil {
			t.Fatalf("could not stand a directory in the way: %v", err)
		}
	}
	ledger := ledgerOn(table, path)
	ledger.ClearLeftover()
	if err := add(t, ledger, otherHostRoute); !errors.Is(err, ErrUnrecorded) {
		t.Fatalf("laying beside a record that would not read answered %v", err)
	}

	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".held", path); err != nil {
		t.Fatal(err)
	}
	if err := add(t, ledger, otherHostRoute); err != nil {
		t.Fatalf("the route was not laid once the record read: %v", err)
	}

	if table.standing[earlier] {
		t.Error("the route of the earlier run is still standing")
	}
	ways, err := jsonstore.Read[[]recordedWay](path)
	if recorded := entriesOf(ways); err != nil || !slices.Equal(recorded, []entry{otherHostRoute}) {
		t.Errorf("the record names %v, %v, want the route laid once it read", recorded, err)
	}
}

// Another process holds the record open against reading but not against a
// rename, as Windows allows. Once it lets go, the copy set aside still counts.
func TestARecordThatWouldNotReadForAWhileIsTakenBackOnceItReads(t *testing.T) {
	table := newFakeTable()
	earlier := entry{
		destination: netip.MustParsePrefix("203.0.113.41/32"),
		luid:        winipcfg.LUID(11),
		nextHop:     netip.MustParseAddr("192.168.1.1"),
	}
	path := filepath.Join(t.TempDir(), "bypass.json")
	table.standing[earlier] = true
	if err := jsonstore.Save(path, recordOf([]entry{earlier})); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("the record could not be held: %v", err)
	}
	if _, err := os.ReadFile(path); err == nil {
		_ = windows.CloseHandle(holder)
		t.Skip("this machine reads a file held without sharing")
	}
	ledger := ledgerOn(table, path)
	var again func()
	ledger.retry.Schedule = func(_ time.Duration, retry func()) { again = retry }

	ledger.ClearLeftover()
	if !table.standing[earlier] || again == nil {
		t.Fatalf("standing %v, retry %v: the record read while it was held", table.standing[earlier], again != nil)
	}
	again()
	if !table.standing[earlier] {
		t.Fatal("the route went while its record would not read")
	}

	if err := windows.CloseHandle(holder); err != nil {
		t.Fatal(err)
	}
	again()

	if table.standing[earlier] {
		t.Error("the route of the earlier run is still standing")
	}
	if _, err := os.Stat(path + ".unreadable"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the copy outlived the routes it named: %v", err)
	}
}

func TestACopyAnEarlierRunSetAsideIsTakenBackAtTheNextStart(t *testing.T) {
	table := newFakeTable()
	earlier := entry{
		destination: netip.MustParsePrefix("203.0.113.42/32"),
		luid:        winipcfg.LUID(11),
		nextHop:     netip.MustParseAddr("192.168.1.1"),
	}
	path := filepath.Join(t.TempDir(), "bypass.json")
	table.standing[earlier] = true
	if err := jsonstore.Save(path+".unreadable", recordOf([]entry{earlier})); err != nil {
		t.Fatal(err)
	}

	ledgerOn(table, path).ClearLeftover()

	if table.standing[earlier] {
		t.Error("the route the copy named is still standing")
	}
	if _, err := os.Stat(path + ".unreadable"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the copy outlived the routes it named: %v", err)
	}
}

func TestATornCopyAnEarlierRunSetAsideIsRemovedAtTheNextStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bypass.json")
	sparsefile.Write(t, path+".unreadable", 500<<20, `[{"luid":11,`, "\n")

	ledgerOn(newFakeTable(), path).ClearLeftover()

	if _, err := os.Stat(path + ".unreadable"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the torn copy stays to be read at every start: %v", err)
	}
}

func TestASetThatCouldNotBeRecordedStillLetsTheDroppedRangesGo(t *testing.T) {
	table := newFakeTable()
	bypass := Bypass{ledger: Ledger{table: table}}
	old := netip.MustParsePrefix("5.8.0.0/16")
	if _, _, err := bypass.Lay(gateways(), []netip.Prefix{old}, nil); err != nil {
		t.Fatalf("the set was not laid: %v", err)
	}
	blocker := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatalf("the stand-in for the data directory was not written: %v", err)
	}
	bypass.RecordIn(filepath.Join(blocker, "bypass.json"))

	_, _, err := bypass.Lay(gateways(), []netip.Prefix{netip.MustParsePrefix("31.13.0.0/16")}, nil)

	if !errors.Is(err, ErrUnrecorded) {
		t.Fatalf("laying without a record answered %v", err)
	}
	if bypass.Count() != 0 || len(table.standing) != 0 {
		t.Errorf("the set holds %d ranges and %d stand, want none", bypass.Count(), len(table.standing))
	}
}

// One DNS answer's route and its expiry: two writes of a record already holding [held].
func BenchmarkARouteLaidAndTakenBackBesideAHeldRecord(b *testing.B) {
	for _, held := range []int{0, 100, 1000, 10000} {
		b.Run(fmt.Sprintf("held=%d", held), func(b *testing.B) {
			ledger := ledgerOn(newFakeTable(), filepath.Join(b.TempDir(), "names.json"))
			for index := range held {
				address := netip.AddrFrom4([4]byte{10, byte(index >> 16), byte(index >> 8), byte(index)})
				if err := ledger.Add(netip.PrefixFrom(address, 32), 11, hostRoute.nextHop, 0); err != nil {
					b.Fatalf("the record was not filled: %v", err)
				}
			}

			b.ResetTimer()
			for b.Loop() {
				if err := ledger.Add(hostRoute.destination, uint64(hostRoute.luid), hostRoute.nextHop, 0); err != nil {
					b.Fatalf("the route was not laid: %v", err)
				}
				if err := ledger.Remove(hostRoute.destination, uint64(hostRoute.luid), hostRoute.nextHop); err != nil {
					b.Fatalf("the route was not taken back: %v", err)
				}
			}
		})
	}
}

func TestTheTableReadingKnowsTheRoutesALedgerHolds(t *testing.T) {
	// Its own addresses: what the other tests' ledgers hold is held process-wide too.
	ours := entry{
		destination: netip.MustParsePrefix("203.0.113.7/32"),
		luid:        winipcfg.LUID(77),
		nextHop:     netip.MustParseAddr("192.168.7.1"),
	}
	foreign := ours
	foreign.destination = netip.MustParsePrefix("203.0.113.8/32")
	table := newFakeTable()
	ledger := ledgerOn(table, "")
	table.standing[foreign] = true

	_ = ledger.AddAll([]HostRoute{
		{Destination: ours.destination, LUID: uint64(ours.luid), NextHop: ours.nextHop},
		{Destination: foreign.destination, LUID: uint64(foreign.luid), NextHop: foreign.nextHop},
	}, 0)

	if !laidHere(ours) {
		t.Error("a route the ledger laid was taken for somebody else's")
	}
	if laidHere(foreign) {
		t.Error("a route that stood before was taken for ours")
	}
	if err := ledger.Remove(ours.destination, uint64(ours.luid), ours.nextHop); err != nil {
		t.Fatal(err)
	}
	if laidHere(ours) {
		t.Error("a route taken back is still counted as ours")
	}
}
