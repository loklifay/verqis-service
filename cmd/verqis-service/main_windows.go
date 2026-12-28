// Command verqis-service is the privileged Windows half of the desktop client:
// it owns the tunnel and is the only part running with administrator rights.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/windows/svc"

	"verqis-service/internal/awgtunnel"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/logging"
	"verqis-service/internal/rpc"
	"verqis-service/internal/splittunnel"
	"verqis-service/internal/tunnel"
	"verqis-service/internal/winsvc"
	"verqis-service/internal/zapret"
)

func main() {
	arguments := os.Args[1:]
	mode := ""
	if len(arguments) > 0 {
		mode = arguments[0]
	}

	switch mode {
	case "":
		runAsService()
	case "install":
		exit(winsvc.Serialized(install))
	case "uninstall":
		exit(winsvc.Serialized(uninstall))
	case "remove-previous":
		exit(winsvc.Serialized(removePrevious))
	case "restore-previous":
		exit(winsvc.Serialized(winsvc.RestorePrevious))
	case "commit-previous":
		if len(arguments) > 1 && arguments[1] == "let-go" {
			exit(winsvc.Serialized(winsvc.LetGoPrevious))
		}
		exit(winsvc.Serialized(winsvc.CommitPrevious))
	case "finish-removals":
		exit(winsvc.Serialized(winsvc.FinishRemovals))
	case "put-back-data":
		exit(winsvc.Serialized(func() error {
			return errors.Join(winsvc.PutBackData(), winsvc.PutBackAutostart())
		}))
	case "remove-user-data", "put-back-user-data":
		if len(arguments) < 2 {
			exit(fmt.Errorf("%s needs a directory", mode))
		}
		act := winsvc.RemoveUserData
		if mode == "put-back-user-data" {
			act = winsvc.PutBackUserData
		}
		exit(winsvc.Serialized(func() error { return act(arguments[1]) }))
	case "split-tunnel":
		if len(arguments) < 2 {
			exit(fmt.Errorf("split-tunnel needs install, uninstall, take, take-manual or return"))
		}
		exit(splitTunnel(arguments[1]))
	case "dpi-engine":
		if len(arguments) < 2 {
			exit(fmt.Errorf("dpi-engine needs install or remove"))
		}
		exit(dpiEngine(arguments[1]))
	case "killswitch":
		if len(arguments) < 2 {
			exit(fmt.Errorf("killswitch needs status or release"))
		}
		exit(killSwitch(arguments[1]))
	case "run":
		exit(runInForeground())
	case "tunnel":
		if len(arguments) < 2 {
			exit(fmt.Errorf("tunnel mode needs a config path"))
		}
		// Same data directory as the manager, or the ring log falls back to the shared one.
		root, err := tunnel.PresetDataDirectory()
		if err != nil {
			exit(err)
		}
		// Claimed before amneziawg-windows logs, so its endpoint and key lines are redacted.
		if err := logging.Init("TUN"); err != nil {
			exit(err)
		}
		if err := logging.KeepAliasKey(root); err != nil {
			logging.Printf("the log aliases are off: %v", err)
		}
		// A chain's first hop comes as a file of its own beside the config.
		rest := arguments[2:]
		opened := slices.Contains(rest, awgtunnel.OpenFlag)
		entered := slices.ContainsFunc(rest, func(argument string) bool { return argument != awgtunnel.OpenFlag })
		carrier, err := tunnel.EntryCarrier(arguments[1], entered)
		if err != nil {
			exit(err)
		}
		exit(awgtunnel.Run(arguments[1], carrier, opened))
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q\n", mode)
		os.Exit(2)
	}
}

// install leaves the client where it is, so the service is told where: the
// directory is closed by then, and the record is read as soon as it starts.
func install() error {
	if err := protectOwnDirectory(); err != nil {
		return err
	}
	finishRemovals()
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if _, err = tunnel.PresetDataDirectory(); err != nil {
		return err
	}
	return winsvc.Install(executable, filepath.Dir(executable))
}

func protectOwnDirectory() error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	return winsvc.ProtectInstallDirectory(filepath.Dir(executable))
}

func removePrevious() error {
	finishRemovals()
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	// The record of what is taken down needs a directory only the service and administrators write.
	if _, err = tunnel.PresetDataDirectory(); err != nil {
		return err
	}
	if err = winsvc.RemovePrevious(executable); err != nil {
		return err
	}
	return winsvc.ForgetClientDirectory()
}

// uninstall releases the strict kill switch first, since its filters outlive
// the product otherwise, and both drivers before their files are deleted.
func uninstall() error {
	if removed, err := killswitch.ReleasePersistent(); err != nil {
		fmt.Fprintf(os.Stderr, "could not take the kill switch filters off: %v\n", err)
	} else if removed.Total() > 0 {
		fmt.Fprintf(os.Stderr, "removed %d kill switch filters\n", removed.Total())
	}
	killswitch.SweepSessionSets()
	if err := killswitch.OpenGuests(); err != nil {
		fmt.Fprintf(os.Stderr, "could not let the guests of Hyper-V out: %v\n", err)
	}
	if err := splittunnel.RemoveService(); err != nil {
		fmt.Fprintf(os.Stderr, "could not remove the split tunnel driver: %v\n", err)
	}
	if directory, err := zapret.Directory(); err == nil {
		if err := zapret.RemoveDriver(directory); err != nil {
			fmt.Fprintf(os.Stderr, "could not remove the WinDivert driver: %v\n", err)
		}
	}
	if executable, err := os.Executable(); err == nil {
		removed, err := winsvc.RemoveAutostart(filepath.Dir(executable))
		if err != nil {
			fmt.Fprintf(os.Stderr, "could not remove the autostart entries: %v\n", err)
		}
		if removed > 0 {
			fmt.Fprintf(os.Stderr, "removed %d autostart entries\n", removed)
		}
		if _, err := winsvc.RemoveDesktopShortcut(filepath.Dir(executable)); err != nil {
			fmt.Fprintf(os.Stderr, "could not remove the desktop shortcut: %v\n", err)
		}
	}
	return winsvc.Uninstall()
}

func finishRemovals() {
	if err := winsvc.FinishRemovals(); err != nil {
		logging.Printf("removal: what earlier uninstalls set aside is unknown: %v", err)
	}
}

func runAsService() {
	root, err := tunnel.PresetDataDirectory()
	if err != nil {
		os.Exit(1)
	}
	if err := logging.Init("MGR"); err != nil {
		os.Exit(1)
	}
	if err := logging.KeepAliasKey(root); err != nil {
		logging.Printf("the log aliases are off: %v", err)
	}
	logging.KeepFloor(root)
	// A service has no stderr, so a runtime panic report would otherwise be lost.
	if err := logging.CaptureCrashes(root); err != nil {
		logging.Printf("the crash log is not being written: %v", err)
	}
	logging.Printf("verqis-service %s, protocol %d", buildStamp, rpc.ProtocolVersion)
	if err := svc.Run(winsvc.ManagerName, &managerService{}); err != nil {
		logging.Printf("service stopped: %v", err)
		os.Exit(1)
	}
}
