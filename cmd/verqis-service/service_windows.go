package main

import (
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"

	"verqis-service/internal/logging"
	"verqis-service/internal/rpc"
	"verqis-service/internal/tunnel"
	"verqis-service/internal/winsvc"
)

// Power broadcast event types from WinUser.h, absent from x/sys/windows.
// PBT_APMRESUMESUSPEND follows PBT_APMRESUMEAUTOMATIC only after a
// user-initiated wake.
const (
	pbtResumeSuspend   = 0x0007
	pbtResumeAutomatic = 0x0012
)

// returnsAfterDying: filters of a dynamic session die with the service by themselves.
func returnsAfterDying() bool { return true }

func isResume(event uint32) bool {
	return event == pbtResumeAutomatic || event == pbtResumeSuspend
}

// reportStopping tells the SCM the stop has begun, and each stage as it ends.
// Pre-shutdown is accepted because removing the tunnel service and its adapter
// does not fit in the five seconds of an ordinary stop.
func reportStopping(changes chan<- svc.Status, plan stopPlan) stopPlan {
	var checkPoint uint32
	plan.staged = func() {
		waitHint := max(plan.left(), resetGrace) / time.Millisecond
		changes <- svc.Status{State: svc.StopPending, CheckPoint: checkPoint, WaitHint: uint32(waitHint)}
		checkPoint++
	}
	plan.stageDone()
	return plan
}

type managerService struct{}

func (s *managerService) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}

	if err := protectOwnDirectory(); err != nil {
		logging.Unexpected(logging.ServiceUnstartable,
			"will not run as the system from here: %v", err)
		if errors.Is(err, winsvc.ErrFolderExposed) {
			return true, winsvc.ExitFolderExposed
		}
		return true, winsvc.ExitStartFailed
	}
	controller, listener, deaf, err := serve()
	if err != nil {
		logging.Unexpected(logging.ServiceUnstartable,
			"could not start: %v", err)
		if errors.Is(err, errPipeUnavailable) {
			return true, winsvc.ExitPipeUnavailable
		}
		return true, winsvc.ExitStartFailed
	}
	defer listener.Close()

	changes <- svc.Status{
		State: svc.Running,
		Accepts: svc.AcceptStop | svc.AcceptPreShutdown | svc.AcceptShutdown |
			svc.AcceptPowerEvent,
	}
	go winsvc.EnsureConfigured()
	go func() {
		if err := winsvc.Serialized(winsvc.FinishRemovals); err != nil {
			logging.Printf("removal: what earlier uninstalls set aside stays: %v", err)
		}
	}()
	go raiseAfterUpdate()
	for {
		select {
		case err := <-deaf:
			logging.Printf("%v; restarting", err)
			stop(controller, listener, planStop())
			// The SCM runs recovery only for a service that ends without reporting stopped.
			os.Exit(1)
		case request, open := <-requests:
			if !open {
				return false, 0
			}
			switch request.Cmd {
			case svc.Stop, svc.PreShutdown, svc.Shutdown:
				stop(controller, listener, reportStopping(changes, planStop()))
				return false, 0
			case svc.PowerEvent:
				if isResume(request.EventType) {
					resumed(controller)
				}
			case svc.Interrogate:
				changes <- request.CurrentStatus
			}
		}
	}
}

// runInForeground tolerates a missing ring log, as a developer cannot write under
// Program Files. Ctrl+C stops like the SCM does, so no tunnel service is left
// registered.
func runInForeground() error {
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM)
	root, err := tunnel.PresetDataDirectory()
	if err != nil {
		return err
	}
	if err := logging.Init("MGR"); err != nil {
		logging.Printf("running without the ring log: %v", err)
	}
	if err := logging.KeepAliasKey(root); err != nil {
		logging.Printf("the log aliases are off: %v", err)
	}
	logging.KeepFloor(root)
	controller, listener, deaf, err := serve()
	if err != nil {
		return err
	}
	defer listener.Close()

	select {
	case <-interrupted:
		logging.Printf("interrupted; taking the session down")
	case err = <-deaf:
		logging.Printf("%v; taking the session down", err)
	}
	stop(controller, listener, planStop())
	return err
}

func registerPlatform(server *rpc.Server, controller *tunnel.Manager) (background func()) {
	registerUpdate(server)
	background = registerDpi(server, controller)
	registerAppTraffic(server)
	return background
}
