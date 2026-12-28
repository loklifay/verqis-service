// Command verqis-service is the privileged half of the desktop client: it owns
// the tunnel and is the only part running as root.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"verqis-service/internal/killswitch"
	"verqis-service/internal/logging"
	"verqis-service/internal/rpc"
	"verqis-service/internal/tunnel"
	"verqis-service/internal/zapret"
)

func main() {
	arguments := os.Args[1:]
	mode := ""
	if len(arguments) > 0 {
		mode = arguments[0]
	}

	switch mode {
	case "", "run":
		exit(runService())
	case "install":
		exit(install())
	case "uninstall":
		exit(uninstall())
	case "killswitch":
		if len(arguments) < 2 {
			exit(errors.New("killswitch needs status or release"))
		}
		exit(killSwitch(arguments[1]))
	case "dpi-engine":
		if len(arguments) < 2 {
			exit(errors.New("dpi-engine needs install or remove"))
		}
		exit(dpiEngine(arguments[1]))
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q\n", mode)
		os.Exit(2)
	}
}

// runService is what systemd starts: the same in the foreground by hand. The
// journal keeps stderr, so the ring is a copy for the client to read.
func runService() error {
	// First, so a stop during startup still takes the rules down.
	stopping := make(chan os.Signal, 1)
	signal.Notify(stopping, syscall.SIGTERM, syscall.SIGINT)
	root, err := tunnel.PresetDataDirectory()
	if err != nil {
		return err
	}
	trimmed := logging.TrimStdout()
	if err := logging.Init("MGR"); err != nil {
		return err
	}
	if trimmed != nil {
		logging.Printf("%v", trimmed)
	}
	if err := logging.KeepAliasKey(root); err != nil {
		logging.Printf("the log aliases are off: %v", err)
	}
	if err := logging.CaptureCrashes(root); err != nil {
		logging.Printf("the crash log is not being written: %v", err)
	}
	logging.Printf("verqis-service %s, protocol %d", buildStamp, rpc.ProtocolVersion)
	directory, err := zapret.Directory()
	if err == nil {
		err = zapret.EndLeftover(directory)
	}
	if err != nil {
		logging.Printf("dpi engine: a run an earlier service left may still hold the queue: %v", err)
	}
	if err := zapret.SweepCapture(); err != nil {
		logging.Printf("dpi engine: a capture an earlier service left stays: %v", err)
	}

	controller, listener, deaf, err := serve()
	if err != nil {
		logging.Unexpected(logging.ServiceUnstartable, "could not start: %v", err)
		return err
	}
	defer listener.Close()
	// A bus that does not answer blocks the connect forever.
	go func() {
		defer logging.Recover("connecting to logind")
		if err := hearResumes(func() { resumed(controller) }); err != nil {
			logging.Printf("logind's sleep signals are not heard, the wall clock stands in: %v", err)
		}
	}()

	select {
	case received := <-stopping:
		logging.Printf("%v; taking the session down", received)
	case err = <-deaf:
		// systemd restarts a service that ends with a failure.
		logging.Printf("%v; restarting", err)
	}
	stop(controller, listener, planStop())
	return err
}

// killSwitch serves the package scripts: a removal must not leave the machine
// blocked.
func killSwitch(action string) error {
	switch action {
	case "status":
		standing, err := killswitch.StandingFilters()
		if err != nil {
			return err
		}
		fmt.Printf("%d kill switch rules standing\n", standing.Total())
		return nil
	case "release":
		removed, err := killswitch.ReleasePersistent()
		if err != nil {
			return err
		}
		stored, unread := storedKillSwitch()
		fmt.Println(releaseReport(fmt.Sprintf("removed %d kill switch rules", removed.Total()), stored, unread))
		return nil
	default:
		return fmt.Errorf("unknown killswitch action %q", action)
	}
}
