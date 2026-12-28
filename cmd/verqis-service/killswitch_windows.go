package main

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"

	"verqis-service/internal/killswitch"
	"verqis-service/internal/tunnel"
	"verqis-service/internal/winsvc"
)

var errNotElevated = errors.New(
	"this needs administrator rights: open an elevated command prompt and run it again")

// killSwitch opens WFP itself instead of asking the service, so it works when the
// service will not start.
func killSwitch(action string) error {
	switch action {
	case "status", "release":
	default:
		return fmt.Errorf("killswitch takes status or release, not %q", action)
	}

	// FwpmEngineOpen0 succeeds unelevated, the enumeration after it fails.
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errNotElevated
	}

	if action == "status" {
		return killSwitchStatus()
	}
	return killSwitchRelease()
}

// killSwitchStatus prints the switched-off count beside the start type: BFE
// disables a provider's filters when its service is not set to start
// automatically.
func killSwitchStatus() error {
	standing, err := killswitch.StandingFilters()
	if err != nil {
		return fmt.Errorf("the filtering engine did not answer: %w", err)
	}

	fmt.Printf("%-14s %s\n", "Mode", storedKillSwitchMode())
	fmt.Printf("%-14s %d standing, %d of them switched off\n",
		"Filters", standing.Filters, standing.Disabled)
	fmt.Printf("%-14s %d, acting before BFE starts\n", "Boot-time", standing.BootTime)
	fmt.Printf("%-14s %s, start type %s\n", "Service", winsvc.ManagerName, startType())
	fmt.Println(verdict(standing))
	return nil
}

func verdict(standing killswitch.Persisted) string {
	switch {
	case standing.Disabled > 0:
		return "These filters block nothing: BFE has switched them off, which it does " +
			"when the service they belong to is not set to start automatically."
	case standing.Reach == killswitch.ReachMachine:
		return "Traffic outside the tunnel is blocked right now, but for the local networks and " +
			"resolvers the set lets through, and stays blocked across a restart of the service and of this machine."
	case standing.Reach == killswitch.ReachChosen:
		return "The chosen programs are blocked outside the tunnel right now, and stay blocked " +
			"across a restart of the service and of this machine; every other program goes as usual."
	case standing.Filters > 0:
		return "Filters of the kill switch stand, but not as one whole set, so part of the traffic " +
			"may pass. Release them and choose the mode in the application again."
	case standing.BootTime > 0:
		return "Nothing is blocked right now, and the boot-time set will block at the next boot."
	default:
		return "Nothing of the kill switch is in the filtering engine."
	}
}

// killSwitchRelease also forgets the mode, so a returning service does not
// reinstall the set.
func killSwitchRelease() error {
	// An engine that does not answer leaves the mode as it is.
	if _, err := killswitch.StandingFilters(); err != nil {
		return fmt.Errorf("the filtering engine did not answer: %w", err)
	}

	// Before the filters, or a running service would reinstall them.
	forgetKillSwitchMode()

	removed, err := killswitch.ReleasePersistent()
	if err != nil {
		return fmt.Errorf("the filters did not come off: %w", err)
	}
	if err := killswitch.OpenGuests(); err != nil {
		fmt.Printf("The guests of Hyper-V are still closed off: %v\n", err)
	}

	took := "The kill switch had nothing in the filtering engine."
	if removed.Total() > 0 {
		took = fmt.Sprintf("Removed %d filters and %d boot-time filters.", removed.Filters, removed.BootTime)
	}
	stored, unread := storedKillSwitch()
	fmt.Println(releaseReport(took, stored, unread))
	return nil
}

// storedKillSwitchMode is what the service restores at its next start, not what
// stands now.
func storedKillSwitchMode() string {
	saved, err := storedKillSwitch()
	if err != nil {
		return fmt.Sprintf("unreadable, the filters standing are kept at start: %v", err)
	}
	return fmt.Sprintf("%s (as it was written down)", saved.Mode)
}

func startType() string {
	if answer := winsvc.ManagerStartType(); answer != "" {
		return answer
	}
	return "unknown"
}

func forgetKillSwitchMode() {
	store, err := tunnel.KillSwitchStore()
	if err == nil {
		err = store.Save(killswitch.Saved{Mode: killswitch.Off})
	}
	if err != nil {
		fmt.Fprintf(os.Stderr,
			"the chosen mode could not be forgotten, so the service may block again: %v\n", err)
	}
}
