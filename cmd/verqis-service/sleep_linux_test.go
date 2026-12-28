package main

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestOnlyTheEndOfASleepIsAResume(t *testing.T) {
	signal := func(name string, body ...any) *dbus.Signal {
		return &dbus.Signal{Path: logindPath, Name: name, Body: body}
	}
	cases := []struct {
		name   string
		signal *dbus.Signal
		want   bool
	}{
		{"after the sleep", signal(logindManager+".PrepareForSleep", false), true},
		{"before the sleep", signal(logindManager+".PrepareForSleep", true), false},
		{"another signal", signal(logindManager+".PrepareForShutdown", false), false},
		{"no argument", signal(logindManager + ".PrepareForSleep"), false},
		{"an argument of another type", signal(logindManager+".PrepareForSleep", "false"), false},
		{"nothing", nil, false},
	}
	for _, test := range cases {
		if got := isResume(test.signal); got != test.want {
			t.Errorf("%s: isResume = %v, want %v", test.name, got, test.want)
		}
	}
}
