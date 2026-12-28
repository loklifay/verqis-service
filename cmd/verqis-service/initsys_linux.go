package main

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// initFiles are written by install, so the archive and the client's button
// install the same way.
//
//go:embed init
var initFiles embed.FS

const (
	serviceName   = "verqis-service"
	logDirectory  = "/var/log/verqis"
	logrotateFile = "/etc/logrotate.d/" + serviceName
)

// initHost is the system install acts on: [root] prefixes every path and [run]
// starts every command, so a test gives both of its own.
type initHost struct {
	root string
	pid1 string
	run  func(name string, arguments ...string) error
}

func thisInitHost() initHost {
	comm, _ := os.ReadFile("/proc/1/comm")
	return initHost{root: "/", pid1: strings.TrimSpace(string(comm)), run: runCommand}
}

func runCommand(name string, arguments ...string) error {
	output, err := exec.Command(name, arguments...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s",
			name, strings.Join(arguments, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (m initHost) path(name string) string { return filepath.Join(m.root, name) }

func (m initHost) exists(name string) bool {
	_, err := os.Lstat(m.path(name))
	return err == nil
}

// write puts [content] at [name] through a rename, so an init reading the
// directory never sees half a script.
func (m initHost) write(name string, content []byte, mode fs.FileMode) error {
	target := m.path(name)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	staged := target + ".new"
	if err := os.WriteFile(staged, content, mode); err != nil {
		return err
	}
	if err := os.Chmod(staged, mode); err != nil {
		return err
	}
	return os.Rename(staged, target)
}

func (m initHost) writeTemplate(template, name string, mode fs.FileMode) error {
	content, err := initFiles.ReadFile("init/" + template)
	if err != nil {
		return err
	}
	return m.write(name, content, mode)
}

func (m initHost) remove(names ...string) error {
	var failures []error
	for _, name := range names {
		if err := os.RemoveAll(m.path(name)); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// initSystem is one way a initHost starts services. systemd keeps its own path
// in install_linux.go: its unit is the one the packages ship.
type initSystem struct {
	name      string
	install   func(m initHost) error
	uninstall func(m initHost) error
	// logsToFile: the init appends to one file that nothing rotates by itself.
	logsToFile bool
	// revives: the init starts the service again after it dies.
	revives bool
}

// returnsAfterDying answers whether a service killed here comes back to take down what it left in nftables.
func returnsAfterDying() bool { return revived(thisInitHost()) }

func revived(m initHost) bool {
	system, err := detectInit(m)
	return err == nil && system.revives
}

var errUnknownInit = errors.New("this initHost starts services in a way the service does not know")

// detectInit reads PID 1 before the files: OpenRC also runs under sysvinit's
// PID 1, and runit and s6 leave /etc/init.d behind on many distributions.
func detectInit(m initHost) (initSystem, error) {
	switch {
	case m.exists("/run/systemd/system"):
		return initSystem{name: "systemd", revives: true}, nil
	case m.pid1 == "s6-svscan" || m.exists("/run/s6-rc"):
		return s6, nil
	case m.pid1 == "dinit":
		return dinit, nil
	case m.pid1 == "runit" || m.exists("/run/runit"):
		return runit, nil
	case m.exists("/run/openrc/softlevel"):
		return openrc, nil
	case m.exists("/etc/slackware-version"):
		return slackware, nil
	case m.exists("/etc/init.d"):
		return sysvinit, nil
	}
	return initSystem{}, errUnknownInit
}

const openrcScript = "/etc/init.d/" + serviceName

var openrc = initSystem{
	name:       "OpenRC",
	logsToFile: true,
	revives:    true,
	install: func(m initHost) error {
		if err := m.writeTemplate("openrc", openrcScript, 0o755); err != nil {
			return err
		}
		if err := m.run("rc-update", "add", serviceName, "default"); err != nil {
			return err
		}
		return m.run("rc-service", serviceName, "restart")
	},
	uninstall: func(m initHost) error {
		stopped := m.run("rc-service", serviceName, "stop")
		disabled := m.run("rc-update", "del", serviceName, "default")
		return errors.Join(stopped, disabled, m.remove(openrcScript))
	},
}

// runitDirectories are where a service is defined and where runsvdir looks:
// Artix keeps both under runit's own names, Void and the rest the classic ones.
func runitDirectories(m initHost) (definitions, active string) {
	definitions, active = "/etc/sv", "/var/service"
	if m.exists("/etc/runit/sv") {
		definitions = "/etc/runit/sv"
	}
	if m.exists("/run/runit/service") {
		active = "/run/runit/service"
	}
	return definitions, active
}

var runit = initSystem{
	name:    "runit",
	revives: true,
	install: func(m initHost) error {
		definitions, active := runitDirectories(m)
		directory := definitions + "/" + serviceName
		if err := m.writeTemplate("runit-run", directory+"/run", 0o755); err != nil {
			return err
		}
		if err := m.writeTemplate("runit-log-run", directory+"/log/run", 0o755); err != nil {
			return err
		}
		link := m.path(active + "/" + serviceName)
		if _, err := os.Lstat(link); errors.Is(err, fs.ErrNotExist) {
			if err := os.Symlink(directory, link); err != nil {
				return err
			}
		}
		// runsvdir notices a new link within five seconds, and sv answers only then.
		if err := waitFor(m, directory+"/supervise/ok", 10*time.Second); err != nil {
			return err
		}
		return m.run("sv", "-w", "45", "restart", serviceName)
	},
	uninstall: func(m initHost) error {
		definitions, active := runitDirectories(m)
		stopped := m.run("sv", "-w", "45", "stop", serviceName)
		return errors.Join(stopped, m.remove(active+"/"+serviceName, definitions+"/"+serviceName))
	},
}

func waitFor(m initHost, name string, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for !m.exists(name) {
		if time.Now().After(deadline) {
			return fmt.Errorf("runsvdir did not take up %s", filepath.Dir(name))
		}
		time.Sleep(250 * time.Millisecond)
	}
	return nil
}

// s6-rc as Artix lays it out under s6-frontend: a producer and its logger in
// the store its own packages use, named as one pipeline, and the set made live.
const (
	s6Store    = "/etc/s6/sv"
	s6Producer = serviceName + "-srv"
	s6Logger   = serviceName + "-log"
)

// s6Apply hands the store to the repository and makes the current set live.
func s6Apply(m initHost) error {
	for _, step := range [][]string{{"repository", "sync"}, {"set", "commit"}, {"live", "install"}} {
		if err := m.run("s6", step...); err != nil {
			return err
		}
	}
	return nil
}

var s6 = initSystem{
	name:    "s6-rc",
	revives: true,
	install: func(m initHost) error {
		producer := s6Store + "/" + s6Producer
		logger := s6Store + "/" + s6Logger
		files := []struct{ name, content string }{
			{producer + "/type", "longrun\n"},
			{producer + "/producer-for", s6Logger + "\n"},
			{logger + "/type", "longrun\n"},
			{logger + "/consumer-for", s6Producer + "\n"},
			{logger + "/pipeline-name", serviceName + "\n"},
		}
		for _, file := range files {
			if err := m.write(file.name, []byte(file.content), 0o644); err != nil {
				return err
			}
		}
		if err := m.writeTemplate("s6-run", producer+"/run", 0o755); err != nil {
			return err
		}
		if err := m.writeTemplate("s6-log-run", logger+"/run", 0o755); err != nil {
			return err
		}
		if err := m.run("s6", "repository", "sync"); err != nil {
			return err
		}
		if err := m.run("s6", "set", "enable", serviceName); err != nil {
			return err
		}
		if err := s6Apply(m); err != nil {
			return err
		}
		// Restart rather than start, so an upgrade runs the new file.
		return m.run("s6", "live", "restart", serviceName)
	},
	uninstall: func(m initHost) error {
		stopped := m.run("s6", "live", "stop", serviceName)
		disabled := m.run("s6", "set", "disable", serviceName)
		removed := m.remove(s6Store+"/"+s6Producer, s6Store+"/"+s6Logger)
		return errors.Join(stopped, disabled, removed, s6Apply(m))
	},
}

const dinitService = "/etc/dinit.d/" + serviceName

var dinit = initSystem{
	name:       "dinit",
	logsToFile: true,
	revives:    true,
	install: func(m initHost) error {
		if err := m.writeTemplate("dinit", dinitService, 0o644); err != nil {
			return err
		}
		// A loaded description is not read again, so unload it first.
		_ = m.run("dinitctl", "stop", serviceName)
		_ = m.run("dinitctl", "unload", serviceName)
		if err := m.run("dinitctl", "enable", serviceName); err != nil {
			return m.run("dinitctl", "start", serviceName)
		}
		return nil
	},
	uninstall: func(m initHost) error {
		disabled := m.run("dinitctl", "disable", serviceName)
		stopped := m.run("dinitctl", "stop", serviceName)
		// Unloaded, dinit forgets the service now rather than at the next boot.
		unloaded := m.run("dinitctl", "unload", serviceName)
		return errors.Join(disabled, stopped, unloaded, m.remove(dinitService))
	},
}

const sysvScript = "/etc/init.d/" + serviceName

var sysvinit = initSystem{
	name:       "SysVinit",
	logsToFile: true,
	install: func(m initHost) error {
		if err := m.writeTemplate("sysv", sysvScript, 0o755); err != nil {
			return err
		}
		if err := enableSysv(m); err != nil {
			return err
		}
		return m.run(m.path(sysvScript), "restart")
	},
	uninstall: func(m initHost) error {
		stopped := m.run(m.path(sysvScript), "stop")
		var disabled error
		switch {
		case commandExists("update-rc.d"):
			disabled = m.run("update-rc.d", "-f", serviceName, "remove")
		case commandExists("chkconfig"):
			disabled = m.run("chkconfig", "--del", serviceName)
		}
		return errors.Join(stopped, disabled, m.remove(sysvScript))
	},
}

// enableSysv links the script into the runlevels with the tool the distribution
// has: Debian's family has update-rc.d, the Red Hat family chkconfig.
func enableSysv(m initHost) error {
	switch {
	case commandExists("update-rc.d"):
		return m.run("update-rc.d", serviceName, "defaults")
	case commandExists("chkconfig"):
		return m.run("chkconfig", "--add", serviceName)
	}
	return errors.New("neither update-rc.d nor chkconfig links the script into the runlevels")
}

var commandExists = func(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

const (
	slackwareScript   = "/etc/rc.d/rc." + serviceName
	slackwareStart    = "/etc/rc.d/rc.local"
	slackwareShutdown = "/etc/rc.d/rc.local_shutdown"
)

// slackwareBlock is what rc.local and rc.local_shutdown get, between markers
// uninstall finds again.
func slackwareBlock(action string) string {
	return fmt.Sprintf("# verqis-service begin\nif [ -x %[1]s ]; then\n  %[1]s %[2]s\nfi\n# verqis-service end\n",
		slackwareScript, action)
}

var slackware = initSystem{
	name:       "Slackware",
	logsToFile: true,
	install: func(m initHost) error {
		if err := m.writeTemplate("sysv", slackwareScript, 0o755); err != nil {
			return err
		}
		for file, action := range map[string]string{slackwareStart: "start", slackwareShutdown: "stop"} {
			if err := withBlock(m, file, slackwareBlock(action)); err != nil {
				return err
			}
		}
		return m.run(m.path(slackwareScript), "restart")
	},
	uninstall: func(m initHost) error {
		stopped := m.run(m.path(slackwareScript), "stop")
		failures := []error{stopped}
		for _, file := range []string{slackwareStart, slackwareShutdown} {
			failures = append(failures, withBlock(m, file, ""))
		}
		return errors.Join(append(failures, m.remove(slackwareScript))...)
	},
}

// withBlock replaces the marked block in [file] with [block], appending it the
// first time and taking it out when [block] is empty.
func withBlock(m initHost, file, block string) error {
	content, err := os.ReadFile(m.path(file))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	text := string(content)
	if start := strings.Index(text, "# verqis-service begin\n"); start >= 0 {
		const end = "# verqis-service end\n"
		if stop := strings.Index(text[start:], end); stop >= 0 {
			text = text[:start] + text[start+stop+len(end):]
		}
	}
	if block != "" {
		if text == "" {
			text = "#!/bin/sh\n"
		}
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		text += block
	}
	if text == string(content) {
		return nil
	}
	return m.write(file, []byte(text), 0o755)
}

// prepareLogs makes the directory every init writes into, and rotation for the
// ones that only append.
func prepareLogs(m initHost, system initSystem) error {
	if err := os.MkdirAll(m.path(logDirectory), 0o750); err != nil {
		return err
	}
	if system.logsToFile && m.exists("/etc/logrotate.d") {
		return m.writeTemplate("logrotate", logrotateFile, 0o644)
	}
	return nil
}
