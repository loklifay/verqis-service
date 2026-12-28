package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeHost is an empty root holding [present], and a log of what it was asked
// to run.
func fakeHost(t *testing.T, pid1 string, present ...string) (initHost, *[]string) {
	t.Helper()
	root := t.TempDir()
	for _, name := range present {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(path, 0o755); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var ran []string
	host := initHost{root: root, pid1: pid1, run: func(name string, arguments ...string) error {
		ran = append(ran, strings.TrimPrefix(strings.Join(append([]string{name}, arguments...), " "), root))
		return nil
	}}
	return host, &ran
}

func TestTheInitIsReadOffPidOneBeforeTheFiles(t *testing.T) {
	cases := []struct {
		name    string
		pid1    string
		present []string
		want    string
		revived bool
	}{
		{"systemd", "systemd", []string{"/run/systemd/system/", "/etc/init.d/"}, "systemd", true},
		{"OpenRC under sysvinit's PID 1", "init", []string{"/run/openrc/softlevel", "/etc/init.d/"}, "OpenRC", true},
		{"runit beside a leftover init.d", "runit", []string{"/etc/init.d/"}, "runit", true},
		{"s6-rc", "s6-svscan", []string{"/etc/init.d/"}, "s6-rc", true},
		{"dinit", "dinit", nil, "dinit", true},
		{"Slackware", "init", []string{"/etc/slackware-version", "/etc/rc.d/"}, "Slackware", false},
		{"SysVinit", "init", []string{"/etc/init.d/"}, "SysVinit", false},
	}
	for _, test := range cases {
		host, _ := fakeHost(t, test.pid1, test.present...)
		system, err := detectInit(host)
		if err != nil || system.name != test.want {
			t.Errorf("%s: %q, %v; want %q", test.name, system.name, err, test.want)
		}
		if got := revived(host); got != test.revived {
			t.Errorf("%s: a service that died comes back: %v, want %v", test.name, got, test.revived)
		}
	}

	host, _ := fakeHost(t, "init")
	if _, err := detectInit(host); err != errUnknownInit {
		t.Errorf("a machine with no known init gave %v", err)
	}
	if revived(host) {
		t.Error("an unknown init is trusted to start the service again")
	}
}

func TestEveryInitGetsItsFilesAndStartsTheService(t *testing.T) {
	previous := commandExists
	commandExists = func(name string) bool { return name == "update-rc.d" }
	t.Cleanup(func() { commandExists = previous })

	cases := []struct {
		system  initSystem
		present []string
		files   []string
		ran     []string
	}{
		{openrc, nil, []string{"/etc/init.d/verqis-service"}, []string{
			"rc-update add verqis-service default", "rc-service verqis-service restart",
		}},
		{runit, []string{"/etc/runit/sv/verqis-service/supervise/ok", "/run/runit/service/"}, []string{
			"/etc/runit/sv/verqis-service/run", "/etc/runit/sv/verqis-service/log/run",
			"/run/runit/service/verqis-service",
		}, []string{"sv -w 45 restart verqis-service"}},
		{s6, nil, []string{
			"/etc/s6/sv/verqis-service-srv/run", "/etc/s6/sv/verqis-service-srv/producer-for",
			"/etc/s6/sv/verqis-service-log/run", "/etc/s6/sv/verqis-service-log/pipeline-name",
		}, []string{
			"s6 repository sync", "s6 set enable verqis-service",
			"s6 repository sync", "s6 set commit", "s6 live install",
			"s6 live restart verqis-service",
		}},
		{dinit, nil, []string{"/etc/dinit.d/verqis-service"}, []string{
			"dinitctl stop verqis-service", "dinitctl unload verqis-service", "dinitctl enable verqis-service",
		}},
		{sysvinit, nil, []string{"/etc/init.d/verqis-service"}, []string{
			"update-rc.d verqis-service defaults", "/etc/init.d/verqis-service restart",
		}},
		{slackware, nil, []string{"/etc/rc.d/rc.verqis-service", "/etc/rc.d/rc.local"}, []string{
			"/etc/rc.d/rc.verqis-service restart",
		}},
	}
	for _, test := range cases {
		host, ran := fakeHost(t, "", test.present...)
		if err := test.system.install(host); err != nil {
			t.Errorf("%s: %v", test.system.name, err)
			continue
		}
		for _, name := range test.files {
			if !host.exists(name) {
				t.Errorf("%s did not write %s", test.system.name, name)
			}
		}
		if !slices.Equal(*ran, test.ran) {
			t.Errorf("%s ran %q, want %q", test.system.name, *ran, test.ran)
		}

		if err := test.system.uninstall(host); err != nil {
			t.Errorf("%s: uninstall: %v", test.system.name, err)
		}
		for _, name := range test.files {
			if name != "/etc/rc.d/rc.local" && host.exists(name) {
				t.Errorf("%s left %s behind", test.system.name, name)
			}
		}
	}
}

func TestAScriptAnInitRunsIsExecutable(t *testing.T) {
	host, _ := fakeHost(t, "")
	if err := openrc.install(host); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(host.path(openrcScript))
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("the OpenRC script is %v, %v", info.Mode(), err)
	}
}

func TestTheSlackwareBlockIsWrittenOnceAndTakenOutWhole(t *testing.T) {
	host, _ := fakeHost(t, "")
	original := "#!/bin/sh\n/usr/sbin/ntpd\n"
	if err := host.write(slackwareStart, []byte(original), 0o755); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := withBlock(host, slackwareStart, slackwareBlock("start")); err != nil {
			t.Fatal(err)
		}
	}
	content, _ := os.ReadFile(host.path(slackwareStart))
	if got := strings.Count(string(content), "# verqis-service begin"); got != 1 {
		t.Errorf("the block is there %d times:\n%s", got, content)
	}

	if err := withBlock(host, slackwareStart, ""); err != nil {
		t.Fatal(err)
	}
	if content, _ := os.ReadFile(host.path(slackwareStart)); string(content) != original {
		t.Errorf("rc.local came back as\n%s", content)
	}
}

func TestOnlyAnInitThatAppendsGetsRotation(t *testing.T) {
	for _, test := range []struct {
		system initSystem
		want   bool
	}{{openrc, true}, {dinit, true}, {sysvinit, true}, {runit, false}, {s6, false}} {
		host, _ := fakeHost(t, "", "/etc/logrotate.d/")
		if err := prepareLogs(host, test.system); err != nil {
			t.Fatal(err)
		}
		if got := host.exists(logrotateFile); got != test.want {
			t.Errorf("%s: rotation %v, want %v", test.system.name, got, test.want)
		}
		if !host.exists(logDirectory) {
			t.Errorf("%s: no log directory", test.system.name)
		}
	}
}
