package main

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"verqis-service/internal/logging"
	"verqis-service/internal/pipe"
	"verqis-service/internal/rpc"
	"verqis-service/internal/update"
)

// A release weighs about thirty megabytes, and a slow link is minutes of it.
const updateTimeout = 15 * time.Minute

// A second install would empty the directory under the first one's verified
// file, or under the marker of an installer still running: the installer
// replaces the version only some time after it starts.
var installing sync.Mutex

var errInstalling = errors.New("an install is under way")

// underWay is an installer started for a window that closes on hearing so.
type underWay struct {
	version update.Version
	ended   <-chan error
	// refused has that window back: no new service starts to raise it.
	refused func()
}

// holdInstalling runs [install] alone and keeps the next one out until the
// installer it started has ended.
func holdInstalling(install func() (underWay, error)) (update.Version, error) {
	if !installing.TryLock() {
		return update.Version{}, errInstalling
	}
	started, err := install()
	if err != nil {
		installing.Unlock()
		return update.Version{}, err
	}
	go func() {
		logging.Printf("update: the installer of %s ended without stopping the service: %v", started.version, <-started.ended)
		installing.Unlock()
		started.refused()
	}()
	return started.version, nil
}

func registerUpdate(server *rpc.Server) {
	server.Handle(rpc.MethodUpdateInstall, decodingOr(rpc.ErrInvalidParams, func(conn *rpc.Conn, request rpc.UpdateParams) (any, error) {
		version, err := holdInstalling(func() (underWay, error) {
			return installFor(conn, request)
		})
		if errors.Is(err, errInstalling) {
			return nil, rpc.UpdateFailure("busy")
		}
		if err != nil {
			return nil, err
		}
		logging.Printf("update: the installer of %s is running", version)
		return rpc.UpdateResult{Version: version.String()}, nil
	}))
}

func installFor(conn *rpc.Conn, request rpc.UpdateParams) (underWay, error) {
	// No elevation: only a newer release signed by the release key is installed.
	session, err := pipe.Session(conn.Stream())
	if err != nil {
		logging.Printf("update: the caller's session is unknown: %v", err)
		return underWay{}, rpc.UpdateFailure("no_session")
	}
	user, err := pipe.User(conn.Stream())
	if err != nil {
		logging.Printf("update: the caller's account is unknown: %v", err)
		return underWay{}, rpc.UpdateFailure("no_session")
	}
	installer, err := update.ForThisMachine()
	if err != nil {
		logging.Printf("update: no directory to download into: %v", err)
		return underWay{}, rpc.UpdateFailure("download_failed")
	}
	closed := closedWith(conn.Stream(), conn.Context().Done())

	ctx, cancel := context.WithTimeout(conn.Context(), updateTimeout)
	defer cancel()
	launched, err := installer.Install(ctx, []byte(request.Manifest), request.Signature, update.Caller{Session: session, User: user})
	if err != nil {
		closed.release()
		logging.Printf("update: not installed: %v", err)
		return underWay{}, rpc.UpdateFailure(updateReason(err))
	}
	return underWay{
		version: launched.Version,
		ended:   launched.Ended,
		refused: func() {
			if err := update.RaiseRefused(installer.Directory, launched.Relaunch, closed.wait, raiseRetry, raiseWindow); err != nil {
				logging.Printf("update: the window was not raised again: %v", err)
			}
		},
	}, nil
}

// askerProcess is held from the call on, so its number cannot pass to another
// process before it is waited for. One that could not be held is waited for by
// its connection.
type askerProcess struct {
	handle windows.Handle
	gone   <-chan struct{}
}

// closedWith holds the process on the far end of [stream]. [gone] closes once
// its connection has ended.
func closedWith(stream any, gone <-chan struct{}) askerProcess {
	asker := askerProcess{gone: gone}
	id, err := pipe.ProcessID(stream)
	if err != nil {
		logging.Printf("update: the asking window's process is unknown, its connection is waited for: %v", err)
		return asker
	}
	asker.handle, err = windows.OpenProcess(windows.SYNCHRONIZE, false, id)
	if err != nil {
		logging.Printf("update: the asking window's process would not open, its connection is waited for: %v", err)
	}
	return asker
}

// wait answers whether the process ended by [until], and lets go of it.
// A wait that failed confirms nothing.
func (p askerProcess) wait(until time.Time) bool {
	if p.handle == 0 {
		return p.disconnectedBy(until)
	}
	defer p.release()
	event, err := windows.WaitForSingleObject(p.handle, uint32(max(time.Until(until), 0).Milliseconds()))
	if err != nil {
		logging.Printf("update: the asking window's process could not be waited for: %v", err)
		return false
	}
	return event == windows.WAIT_OBJECT_0
}

func (p askerProcess) disconnectedBy(until time.Time) bool {
	timer := time.NewTimer(max(time.Until(until), 0))
	defer timer.Stop()
	select {
	case <-p.gone:
		return true
	case <-timer.C:
		select {
		case <-p.gone:
			return true
		default:
			return false
		}
	}
}

func (p askerProcess) release() {
	if p.handle != 0 {
		_ = windows.CloseHandle(p.handle)
	}
}

func updateReason(err error) string {
	switch {
	case errors.Is(err, update.ErrNoKey):
		return "no_key"
	case errors.Is(err, update.ErrUnsigned):
		return "unsigned"
	case errors.Is(err, update.ErrNotNewer):
		return "not_newer"
	case errors.Is(err, update.ErrNoAsset):
		return "no_asset"
	case errors.Is(err, update.ErrDigest):
		return "digest_mismatch"
	case errors.Is(err, update.ErrLaunch):
		return "launch_failed"
	default:
		return "download_failed"
	}
}

// raiseAfterUpdate reopens the client window the installer closed, after a failed
// install too.
func raiseAfterUpdate() {
	directory, err := update.Directory()
	if err != nil {
		return
	}
	if !update.AwaitInstaller(directory, installerFinished) {
		return
	}
	relaunch, ok, err := update.ReadMarker(directory)
	if err != nil {
		logging.Printf("update: the relaunch marker would not read: %v", err)
	}
	if !ok {
		return
	}
	installed, err := update.InstalledVersion()
	if err != nil {
		logging.Printf("update: %s was promised and the installed version is unknown: %v", relaunch.Version, err)
	} else {
		logging.Printf("update: %s was promised, %s is installed", relaunch.Version, installed)
	}
	if err := update.RaiseOwed(directory, relaunch, raiseRetry, raiseWindow); err != nil {
		logging.Printf("update: the window was not raised again: %v", err)
	}
}

// installerMutex is held by Windows Installer from the start of an install
// to its commit or the end of its rollback.
const installerMutex = `Global\_MSIExecute`

// installerFinished leaves the marker alone while no install was seen to end:
// a window raised before the result could hold the files a rollback restores,
// and by the marker's expiry its session may be someone else's.
func installerFinished(until time.Time) bool {
	released, err := mutexReleased(installerMutex, until)
	if err != nil {
		logging.Printf("update: Windows Installer's mutex: %v", err)
	}
	if !released {
		logging.Printf("update: no install was seen to end before the relaunch marker expired, the window is not raised")
	}
	return released
}

// mutexReleased waits for the named mutex to be free and lets go of it at
// once. A mutex nobody holds open is free.
func mutexReleased(name string, until time.Time) (bool, error) {
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, err
	}
	mutex, err := windows.OpenMutex(windows.SYNCHRONIZE, false, name16)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(mutex)
	type outcome struct {
		released bool
		err      error
	}
	waited := make(chan outcome, 1)
	go func() {
		// Never unlocked: the thread ends with this goroutine, which abandons a mutex it failed to release.
		runtime.LockOSThread()
		event, err := windows.WaitForSingleObject(mutex, uint32(max(time.Until(until), 0).Milliseconds()))
		switch {
		case err != nil:
			waited <- outcome{err: err}
		case event != windows.WAIT_OBJECT_0 && event != windows.WAIT_ABANDONED:
			waited <- outcome{}
		default:
			waited <- outcome{released: true, err: windows.ReleaseMutex(mutex)}
		}
	}()
	result := <-waited
	return result.released, result.err
}

func raiseWindow(relaunch update.Relaunch) (bool, error) {
	started, err := update.RaiseClient(relaunch.Caller)
	switch {
	case started && err != nil:
		logging.Printf("update: the window started, its handles did not close: %v", err)
		return true, nil
	case err != nil:
		logging.Printf("update: the window was not raised yet: %v", err)
	case started:
		logging.Printf("update: the window of %s was raised again", relaunch.Version)
	}
	return started, err
}

// raiseRetry spaces the tries while the user's session is still being set up.
const raiseRetry = 5 * time.Second
