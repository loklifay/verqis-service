package main

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"verqis-service/internal/killswitch"
)

// unitFile is the same file the packages install.
//
//go:embed verqis-service.service
var unitFile []byte

const (
	unitName = "verqis-service.service"

	// installedExecutable is where the unit runs the service from, as in the packages.
	installedExecutable = "/opt/verqis/verqis-service"

	// localUnit is the administrator's directory: a package owns the other.
	localUnit = "/etc/systemd/system/" + unitName
)

var packagedUnits = []string{
	"/usr/lib/systemd/system/" + unitName,
	"/lib/systemd/system/" + unitName,
}

// install puts the service where the init runs it from, registers it with that
// init, and starts it. Run again, it updates and restarts: the button for a
// stopped service and for a missing one is the same.
func install() error {
	if os.Geteuid() != 0 {
		return errors.New("installing the service needs root")
	}
	m := thisInitHost()
	system, err := detectInit(m)
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if executable, err = filepath.EvalSymlinks(executable); err != nil {
		return err
	}
	if executable != installedExecutable {
		if err := copyExecutable(executable, installedExecutable); err != nil {
			return fmt.Errorf("the service was not copied: %w", err)
		}
	}
	if system.install != nil {
		if err := prepareLogs(m, system); err != nil {
			return fmt.Errorf("the log directory was not prepared: %w", err)
		}
		if err := system.install(m); err != nil {
			return fmt.Errorf("%s did not take the service: %w", system.name, err)
		}
		return nil
	}
	if !packaged() {
		if err := os.WriteFile(localUnit, unitFile, 0o644); err != nil {
			return fmt.Errorf("the unit was not written: %w", err)
		}
	}
	for _, step := range [][]string{
		{"daemon-reload"},
		{"enable", unitName},
		{"restart", unitName},
	} {
		if err := systemctl(step...); err != nil {
			return err
		}
	}
	return nil
}

// uninstall takes the kill switch off first, since its rules outlive the
// service, then the registration. Files a package installed are left to the
// package.
func uninstall() error {
	if removed, err := killswitch.ReleasePersistent(); err != nil {
		fmt.Fprintf(os.Stderr, "could not take the kill switch rules off: %v\n", err)
	} else if removed.Total() > 0 {
		fmt.Fprintf(os.Stderr, "removed %d kill switch rules\n", removed.Total())
	}
	m := thisInitHost()
	system, err := detectInit(m)
	if err != nil {
		return err
	}
	if system.uninstall != nil {
		if err := system.uninstall(m); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
		}
		if err := m.remove(logrotateFile); err != nil {
			return err
		}
		if packaged() {
			return nil
		}
		return m.remove(installedExecutable)
	}
	if err := systemctl("disable", "--now", unitName); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
	}
	if packaged() {
		return nil
	}
	for _, path := range []string{localUnit, installedExecutable} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return systemctl("daemon-reload")
}

func packaged() bool {
	for _, path := range packagedUnits {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	return false
}

func systemctl(arguments ...string) error {
	output, err := exec.Command("systemctl", arguments...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s",
			strings.Join(arguments, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

// copyExecutable writes beside the target and renames, so a running service
// keeps the file it started from.
func copyExecutable(source, target string) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	from, err := os.Open(source)
	if err != nil {
		return err
	}
	defer from.Close()
	staged := target + ".new"
	to, err := os.OpenFile(staged, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(to, from); err != nil {
		to.Close()
		return err
	}
	if err := to.Close(); err != nil {
		return err
	}
	return os.Rename(staged, target)
}
