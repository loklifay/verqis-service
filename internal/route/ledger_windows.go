package route

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/logging"
	"verqis-service/internal/retry"
)

// ErrForeign is a route that already stood and is not this service's to take back.
var ErrForeign = errors.New("the route already stands and is not ours")

// ErrUnrecorded is a route not laid because the record that would take it back
// after a crash could not be written.
var ErrUnrecorded = errors.New("routes: not laid, the record would not be written")

type routeTable interface {
	add(item entry, metric uint32) error
	// remove answers nil for a route that is gone, whoever took it.
	remove(item entry) error
}

type systemTable struct{}

func (systemTable) add(item entry, metric uint32) error {
	return item.luid.AddRoute(item.destination, item.nextHop, metric)
}

func (systemTable) remove(item entry) error {
	err := deleteRoute(item)
	if err == nil || absent(err) {
		return nil
	}
	// A route on an interface that is gone went with it.
	if _, lookup := item.luid.Interface(); lookup != nil && absent(lookup) {
		return nil
	}
	return err
}

// deleteRoute is winipcfg's DeleteRoute without its GetIpForwardEntry2, which
// grows with the table: a country's routes took minutes to take back.
func deleteRoute(item entry) error {
	row := &winipcfg.MibIPforwardRow2{}
	row.Init()
	row.InterfaceLUID = item.luid
	if err := row.DestinationPrefix.SetPrefix(item.destination); err != nil {
		return err
	}
	if err := row.NextHop.SetAddr(item.nextHop); err != nil {
		return err
	}
	return row.Delete()
}

func absent(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
}

// Ledger records the routes this service laid where the session's own cleanup does not reach.
// An entry is written down before its route is laid and leaves only once the route is gone.
// Identity is exact, and a route that stood before this service laid it is never recorded.
type Ledger struct {
	mutex sync.Mutex
	path  string
	table routeTable

	held map[entry]struct{}
	// stale were let go of by their owner and would not delete.
	stale map[entry]struct{}
	// broken is a record that would neither read nor be set aside, each write reads it again.
	broken error
	// aside is a record set aside because the read itself failed, read again with the stale routes.
	aside string

	retry retry.Paced
}

// RecordIn names the file the record is kept in. Without one it is kept in memory.
func (l *Ledger) RecordIn(path string) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	l.path = path
}

// ClearLeftover takes back every route the record names, a crashed run's
// included, and those of a copy an earlier run set aside and never read.
func (l *Ledger) ClearLeftover() {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	var aside string
	var read bool
	if l.path != "" {
		if _, err := os.Stat(l.path + ".unreadable"); err == nil {
			l.aside = l.path + ".unreadable"
			aside, read = l.readAsideLocked()
		}
		ways, err := jsonstore.Read[[]recordedWay](l.path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			l.setAsideLocked(err)
		}
		for _, item := range entriesOf(ways) {
			l.holdLocked(item)
		}
	}
	left := len(l.held)
	l.removeLocked(slices.Collect(maps.Keys(l.held)))
	if taken := left - len(l.held); taken > 0 {
		logging.Printf("routes: %d routes an earlier run left in %s taken back",
			taken, filepath.Base(l.path))
	}
	if err := l.writeLocked(); err == nil && read {
		if err := os.Remove(aside); err != nil {
			logging.Printf("routes: %s stays: %v", filepath.Base(aside), err)
		}
	}
	l.retryLaterLocked()
}

// setAsideLocked keeps a record that would not read beside the next one: the
// routes it named cannot be taken back, and writing over it would lose them for
// good. Should even that fail, nothing more is laid under this record.
func (l *Ledger) setAsideLocked(cause error) {
	aside := l.path + ".unreadable"
	if err := os.Rename(l.path, aside); err != nil {
		l.broken = fmt.Errorf("%w; it could not be set aside: %w", cause, err)
		logging.Unexpected(logging.RoutesUnrecorded, "routes: %v", l.broken)
		return
	}
	logging.Unexpected(logging.RoutesUnrecorded,
		"routes: %v; the routes it named stay and it is kept as %s", cause, filepath.Base(aside))
	if jsonstore.Unreadable(cause) {
		l.aside = aside
		l.retryLaterLocked()
	}
}

// readAsideLocked takes back the routes of [Ledger.aside] once it reads, and
// answers the record once they are held for the next write to name.
func (l *Ledger) readAsideLocked() (string, bool) {
	if l.aside == "" {
		return "", false
	}
	ways, err := jsonstore.Read[[]recordedWay](l.aside)
	if jsonstore.Unreadable(err) {
		return "", false
	}
	aside := l.aside
	l.aside = ""
	if errors.Is(err, jsonstore.ErrMalformed) {
		// Nothing it named can be known any more, and it would be read at every start.
		if removeErr := os.Remove(aside); removeErr != nil {
			logging.Printf("routes: %v; it stays: %v", err, removeErr)
			return "", false
		}
		logging.Printf("routes: %v; the routes it named stay and it is removed", err)
		return "", false
	}
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			logging.Printf("routes: %v; the routes it named stay", err)
		}
		return "", false
	}
	if taken := l.takeBackLocked(ways); taken > 0 {
		logging.Printf("routes: %d routes an earlier run left in %s taken back once it read",
			taken, filepath.Base(aside))
	}
	return aside, true
}

// recoverLocked reads again a record that was broken: the routes one that reads
// now names are taken back as a crashed run's, one that still would not read
// is set aside, and either lets the record be written again.
func (l *Ledger) recoverLocked() bool {
	ways, err := jsonstore.Read[[]recordedWay](l.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		l.broken = nil
		l.setAsideLocked(err)
		return l.broken == nil
	}
	l.broken = nil
	if taken := l.takeBackLocked(ways); taken > 0 {
		logging.Printf("routes: %d routes an earlier run left in %s taken back once it read",
			taken, filepath.Base(l.path))
	}
	return true
}

// takeBackLocked removes the routes of an earlier run's record and answers how
// many went. The rest stay held as stale.
func (l *Ledger) takeBackLocked(ways []recordedWay) int {
	var leftover []entry
	for _, item := range entriesOf(ways) {
		// Laid again since by this run: ours now, and recorded as such.
		if _, held := l.held[item]; held || laidHere(item) {
			continue
		}
		l.holdLocked(item)
		leftover = append(leftover, item)
	}
	stale := len(l.stale)
	_ = l.removeLocked(leftover)
	return len(leftover) - (len(l.stale) - stale)
}

// HostRoute is one route by the identity the record keeps.
type HostRoute struct {
	Destination netip.Prefix
	LUID        uint64
	NextHop     netip.Addr
}

func (r HostRoute) entry() entry {
	return entry{destination: r.Destination, luid: winipcfg.LUID(r.LUID), nextHop: r.NextHop}
}

// Add lays one route under the record. [ErrForeign] when it stood already and was not ours.
func (l *Ledger) Add(destination netip.Prefix, luid uint64, nextHop netip.Addr, metric uint32) error {
	route := HostRoute{Destination: destination, LUID: luid, NextHop: nextHop}
	return l.AddAll([]HostRoute{route}, metric)[route]
}

// AddAll lays [routes] under one write of the record and answers why each that
// does not stand as ours failed. A write of the record costs a disk flush.
func (l *Ledger) AddAll(routes []HostRoute, metric uint32) map[HostRoute]error {
	entries := make([]entry, 0, len(routes))
	for _, route := range routes {
		entries = append(entries, route.entry())
	}
	_, notOurs, err := l.lay(entries, metric, nil)
	failed := make(map[HostRoute]error, len(notOurs))
	if errors.Is(err, ErrUnrecorded) {
		for _, route := range routes {
			failed[route] = err
		}
		return failed
	}
	for _, route := range routes {
		if cause, found := notOurs[route.entry()]; found {
			failed[route] = cause
		}
	}
	return failed
}

// Remove takes back one route the record holds. One it does not hold is left alone.
func (l *Ledger) Remove(destination netip.Prefix, luid uint64, nextHop netip.Addr) error {
	return l.RemoveAll([]HostRoute{{Destination: destination, LUID: luid, NextHop: nextHop}})
}

// RemoveAll is [Remove] for [routes] under one write of the record.
func (l *Ledger) RemoveAll(routes []HostRoute) error {
	entries := make([]entry, 0, len(routes))
	for _, route := range routes {
		entries = append(entries, route.entry())
	}
	return l.remove(entries)
}

// Leaving answers whether [host] was let go of and would not delete yet.
func (l *Ledger) Leaving(host HostRoute) bool {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	_, stale := l.stale[host.entry()]
	return stale
}

// Pending is how many routes were let go of and would not delete.
func (l *Ledger) Pending() int {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return len(l.stale)
}

// lay records [entries], adds them, and answers how many stand and why each not
// ours to take back later is not. One that stood already is ours only if the
// record held it, and one that did not go in leaves the record.
func (l *Ledger) lay(entries []entry, metric uint32, current func() bool) (int, map[entry]error, error) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	l.retryLocked()

	recorded := make(map[entry]bool, len(entries))
	wasStale := map[entry]bool{}
	for _, item := range entries {
		if _, known := l.held[item]; known {
			recorded[item] = true
		}
		if _, ok := l.stale[item]; ok {
			wasStale[item] = true
		}
		l.holdLocked(item)
		delete(l.stale, item)
	}
	// Before laying: a route the record does not name would outlive a crash.
	if err := l.writeLocked(); err != nil {
		for _, item := range entries {
			if !recorded[item] {
				l.releaseLocked(item)
			}
			if wasStale[item] {
				l.staleLocked()[item] = struct{}{}
			}
		}
		return 0, nil, fmt.Errorf("%w: %w", ErrUnrecorded, err)
	}

	notOurs := map[entry]error{}
	var untried []entry
	laid, err := lay(l.tableOf(), entries, metric, current,
		func(item entry) {
			if !recorded[item] {
				notOurs[item] = ErrForeign
			}
		},
		func(item entry, cause error) { notOurs[item] = cause },
		func(item entry) {
			if !recorded[item] {
				untried = append(untried, item)
			}
		},
	)
	// An untried route may be another's that stood already, a take-back of the set would delete it.
	for _, item := range untried {
		l.releaseLocked(item)
	}
	if len(notOurs) > 0 || len(untried) > 0 {
		for item := range notOurs {
			l.releaseLocked(item)
		}
		_ = l.writeLocked()
	}
	return laid, notOurs, err
}

// remove takes back [entries] the record holds and forgets each that is gone.
func (l *Ledger) remove(entries []entry) error {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	// The earlier failures first: one that has just failed is not tried again at once.
	l.retryLocked()
	err := l.removeLocked(entries)
	// A record left longer than the routes only tries a delete in vain.
	_ = l.writeLocked()
	return err
}

func (l *Ledger) removeLocked(entries []entry) error {
	var failures []error
	for _, item := range entries {
		if _, ours := l.held[item]; !ours {
			continue
		}
		if err := l.tableOf().remove(item); err != nil {
			l.staleLocked()[item] = struct{}{}
			if len(failures) < keptFailures {
				failures = append(failures, err)
			}
			continue
		}
		l.releaseLocked(item)
		delete(l.stale, item)
	}
	if len(l.stale) > 0 && len(failures) > 0 {
		logging.Printf("routes: %d routes would not be taken back; tried again: %v",
			len(l.stale), failures[0])
	}
	l.retryLaterLocked()
	return errors.Join(failures...)
}

func (l *Ledger) retryLaterLocked() {
	if len(l.stale) == 0 && l.aside == "" {
		l.retry.Settled()
		return
	}
	l.retry.After(firstStaleRetry, lastStaleRetry, l.retryStale)
}

func (l *Ledger) retryStale() {
	defer logging.Recover("taking back routes that would not delete")
	l.mutex.Lock()
	defer l.mutex.Unlock()
	l.retry.Started()
	before := len(l.stale)
	l.retryLocked()
	aside, read := l.readAsideLocked()
	if read || len(l.stale) < before {
		// The copy goes only once the record names what it held.
		if err := l.writeLocked(); err == nil && read {
			if err := os.Remove(aside); err != nil {
				logging.Printf("routes: %s stays: %v", filepath.Base(aside), err)
			}
		}
	}
	l.retryLaterLocked()
}

func (l *Ledger) retryLocked() {
	if len(l.stale) == 0 {
		return
	}
	for item := range l.stale {
		if l.tableOf().remove(item) == nil {
			l.releaseLocked(item)
			delete(l.stale, item)
		}
	}
}

func (l *Ledger) tableOf() routeTable {
	if l.table == nil {
		return systemTable{}
	}
	return l.table
}

func (l *Ledger) holdLocked(item entry) {
	if _, known := l.held[item]; known {
		return
	}
	if l.held == nil {
		l.held = map[entry]struct{}{}
	}
	l.held[item] = struct{}{}
	ownRoutes.mutex.Lock()
	ownRoutes.held[item]++
	ownRoutes.mutex.Unlock()
}

func (l *Ledger) releaseLocked(item entry) {
	if _, known := l.held[item]; !known {
		return
	}
	delete(l.held, item)
	ownRoutes.mutex.Lock()
	if ownRoutes.held[item]--; ownRoutes.held[item] <= 0 {
		delete(ownRoutes.held, item)
	}
	ownRoutes.mutex.Unlock()
}

// ownRoutes is what every ledger of this process holds, for the reading of the
// table that must not take this service's routes for anybody else's.
var ownRoutes = struct {
	mutex sync.Mutex
	held  map[entry]int
}{held: map[entry]int{}}

func laidHere(item entry) bool {
	ownRoutes.mutex.Lock()
	defer ownRoutes.mutex.Unlock()
	return ownRoutes.held[item] > 0
}

func (l *Ledger) staleLocked() map[entry]struct{} {
	if l.stale == nil {
		l.stale = map[entry]struct{}{}
	}
	return l.stale
}

func (l *Ledger) writeLocked() error {
	if l.path == "" {
		return nil
	}
	if l.broken != nil && !l.recoverLocked() {
		return l.broken
	}
	if len(l.held) == 0 {
		if err := os.Remove(l.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			logging.Printf("routes: the record %s stays: %v", filepath.Base(l.path), err)
		}
		return nil
	}
	if err := jsonstore.Save(l.path, recordOf(slices.Collect(maps.Keys(l.held)))); err != nil {
		logging.Printf("routes: the routes were not written down in %s: %v", filepath.Base(l.path), err)
		return err
	}
	return nil
}

// recordedWay is the record grouped by the way out, which it shares but for a
// family or two.
type recordedWay struct {
	LUID     uint64         `json:"luid"`
	NextHop  netip.Addr     `json:"nextHop"`
	Prefixes []netip.Prefix `json:"prefixes"`
}

func recordOf(entries []entry) []recordedWay {
	var ways []recordedWay
	for _, item := range entries {
		index := slices.IndexFunc(ways, func(way recordedWay) bool {
			return way.LUID == uint64(item.luid) && way.NextHop == item.nextHop
		})
		if index < 0 {
			ways = append(ways, recordedWay{LUID: uint64(item.luid), NextHop: item.nextHop})
			index = len(ways) - 1
		}
		ways[index].Prefixes = append(ways[index].Prefixes, item.destination)
	}
	return ways
}

func entriesOf(ways []recordedWay) []entry {
	var entries []entry
	for _, way := range ways {
		for _, prefix := range way.Prefixes {
			entries = append(entries, entry{
				destination: prefix,
				luid:        winipcfg.LUID(way.LUID),
				nextHop:     way.NextHop,
			})
		}
	}
	return entries
}
