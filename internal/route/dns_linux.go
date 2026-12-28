package route

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"verqis-service/internal/dataroot"
	"verqis-service/internal/jsonstore"
	"verqis-service/internal/logging"
	"verqis-service/internal/retry"
)

// systemd-resolved is asked over the system bus, resolvconf where it owns the file.
// Any other machine gets the tunnel's resolvers in the file.
const (
	resolvedName    = "org.freedesktop.resolve1"
	resolvedPath    = "/org/freedesktop/resolve1"
	resolvedManager = "org.freedesktop.resolve1.Manager"

	// resolvedLimit bounds each call, as godbus waits for an answer forever.
	resolvedLimit = 5 * time.Second
)

// ResolvConf and ResolvConfBackup are variables so a test can point them at a
// directory of its own. The backup sits on disk, not in /run: a resolv.conf we
// rewrote outlives a reboot, and so must the way back.
var (
	ResolvConf       = "/etc/resolv.conf"
	ResolvConfBackup = filepath.Join(dataroot.Directory, "resolv.conf.saved")
)

// resolvedStubs are the addresses systemd-resolved listens on for the system.
var resolvedStubs = []netip.Addr{
	netip.MustParseAddr("127.0.0.53"),
	netip.MustParseAddr("127.0.0.54"),
}

// linkDNS remembers how each interface got its resolvers, so the way back is the
// same way.
var (
	linkDNS      = map[int]linkResolvers{}
	linkDNSMutex sync.Mutex
)

// linkResolvers are what one interface handed the machine. The file and the resolvconf record are
// the machine's alone: while a session moves to the other engine both interfaces hold them,
// and the one left standing writes its own back when the other goes.
type linkResolvers struct {
	how     string
	servers []netip.Addr
	record  string
}

const (
	byResolved = "resolved"
	byFile     = "file"
)

// setLinkDNS makes [servers] the machine's resolvers while the interface lives:
// for every name under systemd-resolved, through the routing domain `~.`.
func setLinkDNS(index int, servers []netip.Addr) error {
	how := byFile
	var err error
	var record string
	switch {
	case resolvedInCharge():
		how = byResolved
		err = resolvedSetLink(index, servers)
	case resolvconfInCharge():
		how = byResolvconf
		if record, err = resolvconfSet(index, servers); err != nil {
			logging.Printf("resolvconf refused the tunnel's servers, writing the file: %v", err)
			how = byFile
			err = replaceResolvConf(servers)
		}
	default:
		err = replaceResolvConf(servers)
	}
	if err != nil {
		return err
	}
	linkDNSMutex.Lock()
	linkDNS[index] = linkResolvers{how: how, servers: slices.Clone(servers), record: record}
	linkDNSMutex.Unlock()
	if how == byFile {
		watchResolvConf()
	}
	return nil
}

func revertLinkDNS(index int) {
	linkDNSMutex.Lock()
	reverted := linkDNS[index]
	how := reverted.how
	delete(linkDNS, index)
	remaining, left := sharedResolvers(how)
	servers := slices.Clone(linkDNS[remaining].servers)
	linkDNSMutex.Unlock()
	if left {
		if how == byResolvconf {
			if err := resolvconfRevert(reverted.record); err != nil {
				logging.Printf("the resolvconf record of the tunnel gone stayed: %v", err)
			}
		}
		if err := setLinkDNS(remaining, servers); err != nil {
			logging.Printf("the resolvers of the tunnel left standing did not come back: %v", err)
		}
		return
	}
	switch how {
	case byResolved:
		if err := resolvedCall("RevertLink", int32(index)); err != nil {
			logging.Printf("systemd-resolved kept the resolvers of the tunnel gone: %v", err)
		}
	case byResolvconf:
		if err := resolvconfRevert(reverted.record); err != nil {
			logging.Printf("the tunnel's resolvconf record stayed: %v", err)
		}
	case byFile:
		// The record of an engine still up stays with it.
		stopWatchingResolvConf()
		_ = restoreResolvConfFile()
	}
}

// fileHeld answers whether a session has its servers in the file.
func fileHeld() bool {
	linkDNSMutex.Lock()
	defer linkDNSMutex.Unlock()
	return slices.ContainsFunc(slices.Collect(maps.Values(linkDNS)), func(link linkResolvers) bool {
		return link.how == byFile
	})
}

// sharedResolvers is the interface still standing on the file or the resolvconf record [how] names,
// which another interface wrote over. Called under the mutex.
func sharedResolvers(how string) (int, bool) {
	if how != byFile && how != byResolvconf {
		return 0, false
	}
	for index, other := range linkDNS {
		if other.how == how {
			return index, true
		}
	}
	return 0, false
}

// FlushResolverCache empties systemd-resolved's cache. A machine without it keeps no cache to empty.
// Not a restart, which would cut off every other caller of the resolver (upstream #3140).
func FlushResolverCache() error {
	if !resolvedRunning() {
		return nil
	}
	return resolvedCall("FlushCaches")
}

type linkAddress struct {
	Family  int32
	Address []byte
}

type linkDomain struct {
	Domain      string
	RoutingOnly bool
}

func resolvedSetLink(index int, servers []netip.Addr) error {
	addresses := make([]linkAddress, 0, len(servers))
	for _, server := range servers {
		family := int32(2)
		if server.Is6() {
			family = 10
		}
		addresses = append(addresses, linkAddress{Family: family, Address: server.AsSlice()})
	}
	calls := []struct {
		method string
		args   []any
	}{
		{"SetLinkDNS", []any{int32(index), addresses}},
		{"SetLinkDomains", []any{int32(index), []linkDomain{{Domain: ".", RoutingOnly: true}}}},
		{"SetLinkDefaultRoute", []any{int32(index), true}},
		// A global DNSOverTLS=yes would ask the tunnel's resolver on port 853, which AmneziaDNS does not serve.
		{"SetLinkDNSOverTLS", []any{int32(index), "no"}},
	}
	for _, call := range calls {
		if err := resolvedCall(call.method, call.args...); err != nil {
			return fmt.Errorf("%s: %w", call.method, err)
		}
	}
	return nil
}

func resolvedCall(method string, args ...any) error {
	return resolvedAsk(resolvedManager+"."+method, args...).Err
}

// resolvedAsk calls [method], named in full, on resolved's own object.
func resolvedAsk(method string, args ...any) *dbus.Call {
	bus, err := dbus.SystemBus()
	if err != nil {
		return &dbus.Call{Err: err}
	}
	ctx, cancel := context.WithTimeout(context.Background(), resolvedLimit)
	defer cancel()
	return bus.Object(resolvedName, resolvedPath).CallWithContext(ctx, method, 0, args...)
}

func resolvedRunning() bool {
	running, _ := askResolvedRunning()
	return running
}

func askResolvedRunning() (bool, error) {
	bus, err := dbus.SystemBus()
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), resolvedLimit)
	defer cancel()
	var owned bool
	err = bus.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0, resolvedName).Store(&owned)
	return err == nil && owned, err
}

// resolvedInCharge: resolved running beside a resolv.conf that names other servers answers nobody.
func resolvedInCharge() bool {
	if !resolvedRunning() {
		return false
	}
	servers := nameserversIn(ResolvConf)
	if len(servers) == 0 {
		return false
	}
	for _, server := range servers {
		if !isStub(server) {
			return false
		}
	}
	return true
}

func isStub(address netip.Addr) bool {
	for _, stub := range resolvedStubs {
		if address == stub {
			return true
		}
	}
	return false
}

// writtenMark opens every file the service writes, so the way back can tell it
// from one another writer put there since, even after a crash.
const writtenMark = "# Written by Verqis while a tunnel is up; the original comes back when it goes down.\n"

// savedResolvConf is the file as it was: a link to follow, or the bytes.
type savedResolvConf struct {
	Link    string `json:"link,omitempty"`
	Content []byte `json:"content,omitempty"`
}

// replaceResolvConf saves the file once per session and writes the tunnel's servers in its place.
// A link is replaced by a file, or whoever owns the link's target would write it back.
func replaceResolvConf(servers []netip.Addr) error {
	fileTurn.Lock()
	defer fileTurn.Unlock()
	return replaceResolvConfLocked(servers)
}

func replaceResolvConfLocked(servers []netip.Addr) error {
	if _, err := os.Stat(ResolvConfBackup); errors.Is(err, fs.ErrNotExist) {
		if err := saveResolvConf(); err != nil {
			return fmt.Errorf("the file was not saved: %w", err)
		}
	}
	var text strings.Builder
	text.WriteString(writtenMark)
	for _, server := range servers {
		fmt.Fprintf(&text, "nameserver %s\n", server)
	}
	if err := writeAtomically(ResolvConf, []byte(text.String())); err != nil {
		return err
	}
	noteWritten(servers)
	return nil
}

func saveResolvConf() error {
	saved := savedResolvConf{}
	if target, err := os.Readlink(ResolvConf); err == nil {
		saved.Link = target
	} else {
		content, err := os.ReadFile(ResolvConf)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		saved.Content = content
	}
	encoded, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(ResolvConfBackup), 0o700); err != nil {
		return err
	}
	return writeAtomically(ResolvConfBackup, encoded)
}

// RestoreResolvConf puts back a file a session replaced, and takes out the resolvconf records,
// including what a crash left. A file another writer put in place of the session's stays.
func RestoreResolvConf() error {
	return errors.Join(resolvconfRevertMarked(), restoreResolvConfFile())
}

// errWriterUnknown is a file that could not be read to tell whose it is. The copy stays and the restore is tried again.
var errWriterUnknown = errors.New("whose resolv.conf stands could not be told")

// restoreRetry is the restore tried again while the file would not read.
var restoreRetry retry.Paced

func restoreResolvConfFile() error {
	fileTurn.Lock()
	defer fileTurn.Unlock()
	err := restoreResolvConfFileLocked()
	if errors.Is(err, errWriterUnknown) {
		restoreLaterLocked()
	}
	return err
}

// restoreLaterLocked tries the restore again, spaced out, until it no longer
// meets a file it cannot read or a session writes the file again, whose end
// restores it. Called under [fileTurn].
func restoreLaterLocked() {
	restoreRetry.After(firstStaleRetry, lastStaleRetry, func() {
		fileTurn.Lock()
		defer fileTurn.Unlock()
		restoreRetry.Started()
		if fileHeld() {
			restoreRetry.Settled()
			return
		}
		err := restoreResolvConfFileLocked()
		if errors.Is(err, errWriterUnknown) {
			restoreLaterLocked()
			return
		}
		restoreRetry.Settled()
		if err != nil {
			logging.Printf("resolv.conf did not come back: %v", err)
		}
	})
}

func restoreResolvConfFileLocked() error {
	encoded, err := os.ReadFile(ResolvConfBackup)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	written, err := standsAsWritten()
	if err != nil {
		return fmt.Errorf("%w: %w", errWriterUnknown, err)
	}
	if !written {
		logging.Printf("resolv.conf was rewritten after the tunnel's servers went in; it stays")
		return os.Remove(ResolvConfBackup)
	}
	var saved savedResolvConf
	if err := json.Unmarshal(encoded, &saved); err != nil {
		return fmt.Errorf("the saved resolv.conf is unreadable: %w", err)
	}
	if saved.Link != "" {
		staged := ResolvConf + ".verqis"
		_ = os.Remove(staged)
		if err := os.Symlink(saved.Link, staged); err != nil {
			return err
		}
		if err := os.Rename(staged, ResolvConf); err != nil {
			return err
		}
	} else if err := writeAtomically(ResolvConf, saved.Content); err != nil {
		return err
	}
	return os.Remove(ResolvConfBackup)
}

// standsAsWritten answers whether the file is still the one the service wrote, or gone.
// An error tells nothing.
func standsAsWritten() (bool, error) {
	info, err := os.Lstat(ResolvConf)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return false, nil
	}
	content, err := os.ReadFile(ResolvConf)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return strings.HasPrefix(string(content), writtenMark), nil
}

// writeAtomically replaces [path] in one rename. A file that is a mount point, as a container's
// resolv.conf is, cannot be renamed over and is written in place.
func writeAtomically(path string, content []byte) error {
	err := jsonstore.WriteFileMode(path, content, 0o644)
	if !errors.Is(err, unix.EBUSY) {
		return err
	}
	return os.WriteFile(path, content, 0o644)
}

// resolversByInterface reads every link's servers from systemd-resolved, or the
// file's under index zero, which stands for the whole machine.
func resolversByInterface() (map[uint64][]netip.Addr, error) {
	running, err := askResolvedRunning()
	if running {
		var found map[uint64][]netip.Addr
		if found, err = resolvedServers(); err == nil {
			return found, nil
		}
	}
	return resolversOfFile(running, err)
}

// resolversOfFile answers where resolved did not, [failure] being why. A file naming
// nobody but resolved is no list of none: the machine's servers were not read.
func resolversOfFile(running bool, failure error) (map[uint64][]netip.Addr, error) {
	servers := machineNameservers()
	behind := running || slices.ContainsFunc(servers, isStub)
	if failure != nil && behind && !slices.ContainsFunc(servers, usableResolver) {
		return nil, fmt.Errorf("systemd-resolved did not name its servers: %w", failure)
	}
	return map[uint64][]netip.Addr{0: servers}, nil
}

func usableResolver(server netip.Addr) bool { return !isStub(server) && answersNames(server) }

func resolvedServers() (map[uint64][]netip.Addr, error) {
	var variant dbus.Variant
	if err := resolvedAsk("org.freedesktop.DBus.Properties.Get", resolvedManager, "DNS").Store(&variant); err != nil {
		return nil, err
	}
	var rows []struct {
		Index   int32
		Family  int32
		Address []byte
	}
	if err := dbus.Store([]any{variant.Value()}, &rows); err != nil {
		return nil, err
	}
	found := map[uint64][]netip.Addr{}
	for _, row := range rows {
		address, ok := netip.AddrFromSlice(row.Address)
		if !ok {
			continue
		}
		found[uint64(row.Index)] = append(found[uint64(row.Index)], address.Unmap())
	}
	return found, nil
}

// machineNameservers is resolv.conf as it was before any session replaced it.
func machineNameservers() []netip.Addr {
	if others, standing := resolvconfOthers(); standing {
		return others
	}
	encoded, err := os.ReadFile(ResolvConfBackup)
	if err != nil {
		return nameserversIn(ResolvConf)
	}
	var saved savedResolvConf
	if json.Unmarshal(encoded, &saved) != nil {
		return nameserversIn(ResolvConf)
	}
	if saved.Link != "" {
		return nameserversIn(saved.Link)
	}
	return nameserversOf(string(saved.Content))
}

func nameserversIn(path string) []netip.Addr {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return nameserversOf(string(content))
}

func nameserversOf(content string) []netip.Addr {
	var found []netip.Addr
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		// A scope suffix names a link the address belongs to.
		text, _, _ := strings.Cut(fields[1], "%")
		if address, err := netip.ParseAddr(text); err == nil {
			found = append(found, address.Unmap())
		}
	}
	return found
}

// SystemResolvers are what names go to with the tunnel [exclude] left out, each once.
// Resolved's own stub is the relay, not a resolver.
func SystemResolvers(exclude uint64) ([]netip.Addr, error) {
	byInterface, err := resolversByInterface()
	if err != nil {
		return nil, err
	}
	seen := map[netip.Addr]bool{}
	found := make([]netip.Addr, 0, 4)
	for index, servers := range byInterface {
		if exclude != 0 && index == exclude {
			continue
		}
		for _, server := range servers {
			if seen[server] || !usableResolver(server) {
				continue
			}
			seen[server] = true
			found = append(found, server)
		}
	}
	slices.SortFunc(found, compareAddresses)
	return found, nil
}
