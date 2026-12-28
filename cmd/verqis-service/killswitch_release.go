//go:build windows || linux

package main

import (
	"fmt"

	"verqis-service/internal/killswitch"
	"verqis-service/internal/tunnel"
)

// releaseReport tells what a release opened now apart from what blocks again later.
func releaseReport(took string, stored killswitch.Saved, unread error) string {
	return took + "\n" + nextStartNote(stored, unread) + "\n" +
		"A running service holds its own mode and may put the set back within minutes: " +
		"turn the mode off in the application as well."
}

// nextStartNote is what a start of the service does with the mode as it is written down.
func nextStartNote(stored killswitch.Saved, unread error) string {
	switch {
	case unread != nil:
		return fmt.Sprintf("The stored mode could not be read, so whether the service blocks again at its next start is unknown: %v", unread)
	case stored.Mode == killswitch.Strict:
		return "The strict mode stays stored: the service blocks again at its next start."
	case stored.Mode == killswitch.Soft:
		return "The soft mode stays stored: the service blocks again beside the next tunnel."
	default:
		return "No mode is stored: the service blocks nothing at its next start."
	}
}

func storedKillSwitch() (killswitch.Saved, error) {
	store, err := tunnel.KillSwitchStore()
	if err != nil {
		return killswitch.Saved{}, err
	}
	return store.Load()
}
