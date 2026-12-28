package pipe

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-go/v3/ipc/namedpipe"
	"golang.org/x/sys/windows"
)

func testPath(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf(`\\.\pipe\verqis-service-test-%d-%s`, os.Getpid(), t.Name())
}

func TestSecurityDescriptorIsProtectedAndComplete(t *testing.T) {
	descriptor, err := windows.SecurityDescriptorFromString(securityDescriptor)
	if err != nil {
		t.Fatalf("the descriptor does not parse: %v", err)
	}

	control, _, err := descriptor.Control()
	if err != nil {
		t.Fatalf("no control flags: %v", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Error("the list is not protected, so it inherits")
	}

	dacl, defaulted, err := descriptor.DACL()
	if err != nil {
		t.Fatalf("no list: %v", err)
	}
	if dacl == nil || defaulted {
		t.Fatal("the descriptor carries no list of its own")
	}
	if dacl.AceCount != 4 {
		t.Errorf("the list has %d entries, want 4", dacl.AceCount)
	}
}

func TestInteractiveUsersCannotAddAnInstance(t *testing.T) {
	descriptor, err := windows.SecurityDescriptorFromString(securityDescriptor)
	if err != nil {
		t.Fatalf("the descriptor does not parse: %v", err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		t.Fatalf("no list: %v", err)
	}
	interactive, err := windows.CreateWellKnownSid(windows.WinInteractiveSid)
	if err != nil {
		t.Fatal(err)
	}
	for index := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			t.Fatalf("entry %d: %v", index, err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(interactive) {
			continue
		}
		mask := uint32(ace.Mask)
		if mask&windows.FILE_APPEND_DATA != 0 {
			t.Errorf("interactive users may create an instance: mask %#x", mask)
		}
		if mask&windows.FILE_READ_DATA == 0 || mask&windows.FILE_WRITE_DATA == 0 {
			t.Errorf("interactive users cannot read and write: mask %#x", mask)
		}
		return
	}
	t.Fatal("no entry for interactive users")
}

func TestPathIsTheCanonicalForm(t *testing.T) {
	if want := `\\.\pipe\VerqisService`; Path != want {
		t.Errorf("Path = %q, want %q", Path, want)
	}
}

func TestListenerCarriesALine(t *testing.T) {
	listener, err := listen(testPath(t))
	if err != nil {
		t.Fatalf("the pipe would not open: %v", err)
	}
	defer listener.Close()

	carriesALine(t, listener,
		func() (net.Conn, error) { return namedpipe.DialTimeout(listener.Addr().String(), 5*time.Second) },
		func(net.Conn) {},
	)
}

func TestSecondListenerIsRefused(t *testing.T) {
	path := testPath(t)
	listener, err := listen(path)
	if err != nil {
		t.Fatalf("the pipe would not open: %v", err)
	}
	defer listener.Close()

	second, err := listen(path)
	if err == nil {
		second.Close()
		t.Fatal("a second listener took the same name")
	}
}

// identifies answers what the server side learned about a caller that [connect]
// brought.
func identifies(t *testing.T, connect func(path string) (io.Closer, error)) error {
	t.Helper()

	listener, err := listen(testPath(t))
	if err != nil {
		t.Fatalf("the pipe would not open: %v", err)
	}
	defer listener.Close()

	asked := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			asked <- err
			return
		}
		defer connection.Close()
		_, err = Elevated(connection)
		asked <- err
	}()

	client, err := connect(listener.Addr().String())
	if err != nil {
		t.Fatalf("the client could not reach it: %v", err)
	}
	defer client.Close()

	select {
	case err := <-asked:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the server never answered")
		return nil
	}
}

func TestDialLetsTheServerIdentifyTheCaller(t *testing.T) {
	err := identifies(t, func(path string) (io.Closer, error) {
		return dial(path, 5*time.Second)
	})
	if err != nil {
		t.Errorf("the caller could not be identified: %v", err)
	}
}

// Catches namedpipe.DialTimeout changing its anonymous level unnoticed.
func TestAnAnonymousCallerCannotBeIdentified(t *testing.T) {
	err := identifies(t, func(path string) (io.Closer, error) {
		return namedpipe.DialTimeout(path, 5*time.Second)
	})
	if !errors.Is(err, windows.ERROR_CANT_OPEN_ANONYMOUS) {
		t.Errorf("an anonymous caller answered %v, want ERROR_CANT_OPEN_ANONYMOUS", err)
	}
}

// defaultOwner is who owns what this process creates. An elevated token gives
// it to the administrators only under the default policy: a CI runner hands it
// to the account itself.
func defaultOwner(t *testing.T) *windows.SID {
	t.Helper()
	token := windows.GetCurrentProcessToken()
	var size uint32
	_ = windows.GetTokenInformation(token, windows.TokenOwner, nil, 0, &size)
	buffer := make([]byte, size)
	if err := windows.GetTokenInformation(token, windows.TokenOwner, &buffer[0], size, &size); err != nil {
		t.Fatalf("the token's default owner: %v", err)
	}
	owner, err := (*struct{ Owner *windows.SID })(unsafe.Pointer(&buffer[0])).Owner.Copy()
	if err != nil {
		t.Fatal(err)
	}
	return owner
}

// A pipe this test opens is owned by its default owner, which is the service's
// only where it is LocalSystem or the administrators.
func TestAPipeOfAnUnprivilegedCreatorIsNotTheService(t *testing.T) {
	listener, err := listen(testPath(t))
	if err != nil {
		t.Fatalf("the pipe would not open: %v", err)
	}
	defer listener.Close()
	go func() {
		if connection, err := listener.Accept(); err == nil {
			defer connection.Close()
			time.Sleep(time.Second)
		}
	}()
	client, err := dial(listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("the client could not reach it: %v", err)
	}
	defer client.Close()

	err = CheckOwner(client)
	owner := defaultOwner(t)
	if owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		if err != nil {
			t.Errorf("a pipe the administrators own was refused: %v", err)
		}
		return
	}
	if !errors.Is(err, ErrNotTheService) {
		t.Errorf("a pipe %s owns was taken for the service: %v", owner, err)
	}
}
