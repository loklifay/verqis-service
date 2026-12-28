package route

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"verqis-service/internal/dataroot"
)

// resolvconf owns resolv.conf where it is installed and the file says so. It writes the file again
// on every DHCP renewal, so a file written past it loses the tunnel's servers.
// The tunnel's servers become a record of its own, as wg-quick does it.
var (
	// ResolvconfRecordFile names the records sessions added, a line each, so one a crash left is
	// taken out by the next start. A move between engines holds two.
	ResolvconfRecordFile = filepath.Join(dataroot.Directory, "resolvconf.record")

	// InterfaceOrder is Debian's resolvconf ordering: a record named after an
	// unlisted interface goes last, behind the network's own servers.
	InterfaceOrder = "/etc/resolvconf/interface-order"

	// ResolvconfRecords are where Debian's resolvconf, openresolv and its older releases keep
	// the records, read for the machine's servers while the tunnel's stand alone.
	ResolvconfRecords = []string{
		"/run/resolvconf/interface", "/run/resolvconf/keys", "/run/resolvconf/interfaces",
	}

	runResolvconf = func(input string, arguments ...string) error {
		command := exec.Command("resolvconf", arguments...)
		command.Stdin = strings.NewReader(input)
		output, err := command.CombinedOutput()
		if err != nil {
			return fmt.Errorf("resolvconf %s: %v: %s",
				strings.Join(arguments, " "), err, strings.TrimSpace(string(output)))
		}
		return nil
	}

	resolvconfInstalled = func() bool {
		_, err := exec.LookPath("resolvconf")
		return err == nil
	}

	interfaceName = func(index int) (string, error) {
		found, err := net.InterfaceByIndex(index)
		if err != nil {
			return "", err
		}
		return found.Name, nil
	}
)

const byResolvconf = "resolvconf"

// resolvconfTurn keeps two engines from writing [ResolvconfRecordFile] over
// each other.
var resolvconfTurn sync.Mutex

// resolvconfInCharge reads the header both implementations write at the top of
// the file they generate. An installed resolvconf nobody enabled leaves none.
func resolvconfInCharge() bool {
	if !resolvconfInstalled() {
		return false
	}
	content, err := os.ReadFile(ResolvConf)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(content), "\n") {
		if !strings.HasPrefix(line, "#") {
			break
		}
		if strings.Contains(line, "resolvconf") {
			return true
		}
	}
	return false
}

// resolvconfRecord is the record name for the interface. Debian orders by name, and as wg-quick
// reads its order, the first plain `name*` line (`tun*`) puts the record ahead of the network's.
func resolvconfRecord(index int) (string, error) {
	name, err := interfaceName(index)
	if err != nil {
		return "", err
	}
	content, err := os.ReadFile(InterfaceOrder)
	if err != nil {
		return name, nil
	}
	for _, line := range strings.Split(string(content), "\n") {
		if prefix, ok := strings.CutSuffix(strings.TrimSpace(line), "*"); ok && plainName(prefix) {
			return prefix + "." + name, nil
		}
	}
	return name, nil
}

func plainName(text string) bool {
	if text == "" {
		return false
	}
	for _, character := range text {
		alphanumeric := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9'
		if !alphanumeric && character != '-' {
			return false
		}
	}
	return true
}

// resolvconfSet adds the record first in order and alone in use. openresolv
// reads `-m 0 -x`, Debian's ignores what it does not know. A refused record is unmarked only if it was not already up.
func resolvconfSet(index int, servers []netip.Addr) (string, error) {
	record, err := resolvconfRecord(index)
	if err != nil {
		return "", err
	}
	resolvconfTurn.Lock()
	defer resolvconfTurn.Unlock()
	marked, err := resolvconfMarked()
	if err != nil {
		return "", err
	}
	known := slices.Contains(marked, record)
	if !known {
		if err := resolvconfMark(append(marked, record)); err != nil {
			return "", err
		}
	}
	var text strings.Builder
	for _, server := range servers {
		fmt.Fprintf(&text, "nameserver %s\n", server)
	}
	if err := runResolvconf(text.String(), "-a", record, "-m", "0", "-x"); err != nil {
		if known {
			return "", err
		}
		return "", errors.Join(err, resolvconfMark(slices.DeleteFunc(marked, func(name string) bool { return name == record })))
	}
	return record, nil
}

// resolvconfRevert takes out [record], which a session added. One it could not take out stays marked for the next start.
func resolvconfRevert(record string) error {
	if record == "" {
		return nil
	}
	resolvconfTurn.Lock()
	defer resolvconfTurn.Unlock()
	if resolvconfInstalled() {
		if err := runResolvconf("", "-d", record, "-f"); err != nil {
			return err
		}
	}
	marked, err := resolvconfMarked()
	if err != nil {
		return err
	}
	return resolvconfMark(slices.DeleteFunc(marked, func(name string) bool { return name == record }))
}

// resolvconfRevertMarked takes out every record marked, those a crash left
// included. With none marked there is nothing to take out.
func resolvconfRevertMarked() error {
	resolvconfTurn.Lock()
	defer resolvconfTurn.Unlock()
	marked, err := resolvconfMarked()
	if err != nil || len(marked) == 0 {
		return err
	}
	var failures []error
	if resolvconfInstalled() {
		marked = slices.DeleteFunc(marked, func(record string) bool {
			err := runResolvconf("", "-d", record, "-f")
			failures = append(failures, err)
			return err == nil
		})
	} else {
		marked = nil
	}
	return errors.Join(append(failures, resolvconfMark(marked))...)
}

func resolvconfMarked() ([]string, error) {
	content, err := os.ReadFile(ResolvconfRecordFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(content)), nil
}

// resolvconfMark writes [records] down, and with none takes the file away.
func resolvconfMark(records []string) error {
	if len(records) == 0 {
		if err := os.Remove(ResolvconfRecordFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(ResolvconfRecordFile), 0o700); err != nil {
		return err
	}
	return writeAtomically(ResolvconfRecordFile, []byte(strings.Join(records, "\n")+"\n"))
}

// resolvconfOthers are the servers of every record but the tunnels', or false
// when no tunnel has one standing.
func resolvconfOthers() ([]netip.Addr, bool) {
	resolvconfTurn.Lock()
	marked, err := resolvconfMarked()
	resolvconfTurn.Unlock()
	if err != nil || len(marked) == 0 {
		return nil, false
	}
	var found []netip.Addr
	for _, directory := range ResolvconfRecords {
		entries, err := os.ReadDir(directory)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || slices.Contains(marked, entry.Name()) {
				continue
			}
			found = append(found, nameserversIn(filepath.Join(directory, entry.Name()))...)
		}
	}
	return found, true
}
