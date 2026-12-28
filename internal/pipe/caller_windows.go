package pipe

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"verqis-service/internal/logging"
)

// ErrNotAPipe is returned for a stream that is not a pipe connection, such as the
// buffers tests hand the RPC server.
var ErrNotAPipe = errors.New("the caller is not on a pipe")

var (
	modadvapi32                    = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonateNamedPipeClient = modadvapi32.NewProc("ImpersonateNamedPipeClient")
)

// handleHolder matches namedpipe's unexported connection type.
type handleHolder interface{ Handle() windows.Handle }

func Elevated(stream any) (bool, error) {
	elevated := false
	if err := underCaller(stream, func(token windows.Token) error {
		elevated = token.IsElevated()
		return nil
	}); err != nil {
		return false, err
	}
	return elevated, nil
}

// User is the SID of the caller's account, which tells apart people signed in to
// one machine.
func User(stream any) (string, error) {
	sid := ""
	if err := underCaller(stream, func(token windows.Token) error {
		user, err := token.GetTokenUser()
		if err != nil {
			return err
		}
		sid = user.User.Sid.String()
		return nil
	}); err != nil {
		return "", err
	}
	return sid, nil
}

// Session is the caller's Windows session, where a window of theirs can be raised.
func Session(stream any) (uint32, error) {
	var session, length uint32
	if err := underCaller(stream, func(token windows.Token) error {
		return windows.GetTokenInformation(
			token, windows.TokenSessionId,
			(*byte)(unsafe.Pointer(&session)), uint32(unsafe.Sizeof(session)), &length,
		)
	}); err != nil {
		return 0, err
	}
	return session, nil
}

// ProcessID is the process on the far end of the pipe. A process ID can be
// reused once it ends, so it is opened while the call is still under way.
func ProcessID(stream any) (uint32, error) {
	holder, ok := stream.(handleHolder)
	if !ok {
		return 0, ErrNotAPipe
	}
	var id uint32
	if err := windows.GetNamedPipeClientProcessId(holder.Handle(), &id); err != nil {
		return 0, err
	}
	return id, nil
}

// underCaller runs [look] on the caller's token, taken from the pipe rather than by
// process ID, which can be reused. Impersonation is per thread, so the thread is
// locked.
func underCaller(stream any, look func(windows.Token) error) (err error) {
	holder, ok := stream.(handleHolder)
	if !ok {
		return ErrNotAPipe
	}

	runtime.LockOSThread()
	release := true
	defer func() {
		if release {
			runtime.UnlockOSThread()
		}
	}()

	if err := impersonate(holder.Handle()); err != nil {
		return err
	}
	// A thread that kept the caller's token stays locked, so it dies with the goroutine.
	defer func() {
		if revert := windows.RevertToSelf(); revert != nil {
			logging.Printf("the thread kept the caller's token: %v", revert)
			release = false
			err = fmt.Errorf("could not put the caller's token down: %w", revert)
		}
	}()

	var token windows.Token
	if err := windows.OpenThreadToken(
		windows.CurrentThread(), windows.TOKEN_QUERY, true, &token,
	); err != nil {
		return err
	}
	defer token.Close()

	return look(token)
}

func impersonate(handle windows.Handle) error {
	result, _, err := syscall.SyscallN(
		procImpersonateNamedPipeClient.Addr(), uintptr(handle),
	)
	if result == 0 {
		return err
	}
	return nil
}
