package main

import (
	"github.com/godbus/dbus/v5"

	"verqis-service/internal/logging"
)

const (
	logindPath      = "/org/freedesktop/login1"
	logindManager   = "org.freedesktop.login1.Manager"
	prepareForSleep = "PrepareForSleep"
)

// hearResumes passes logind's end of a sleep to [resumed]. The connection is its
// own: closing the shared one would cut every other caller.
func hearResumes(resumed func()) error {
	bus, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	if err := bus.AddMatchSignal(
		dbus.WithMatchObjectPath(logindPath),
		dbus.WithMatchInterface(logindManager),
		dbus.WithMatchMember(prepareForSleep),
	); err != nil {
		bus.Close()
		return err
	}
	signals := make(chan *dbus.Signal, 4)
	bus.Signal(signals)
	go func() {
		defer logging.Recover("logind's sleep signals")
		for signal := range signals {
			if isResume(signal) {
				resumed()
			}
		}
	}()
	return nil
}

// isResume reads PrepareForSleep(false): logind sends true before a sleep and
// false after it.
func isResume(signal *dbus.Signal) bool {
	if signal == nil || signal.Name != logindManager+"."+prepareForSleep || len(signal.Body) != 1 {
		return false
	}
	starting, ok := signal.Body[0].(bool)
	return ok && !starting
}
