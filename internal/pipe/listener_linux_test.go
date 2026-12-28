package pipe

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testPath(t *testing.T) string {
	return filepath.Join(t.TempDir(), "service.sock")
}

// everyone admits any account, root included.
var everyone = uidRange{low: 0, high: ^uint32(0)}

func TestSocketPathIsWhatTheClientDials(t *testing.T) {
	if want := "/run/verqis/service.sock"; SocketPath != want {
		t.Errorf("SocketPath = %q, want %q", SocketPath, want)
	}
}

func TestListenerCarriesALineAndNamesTheCaller(t *testing.T) {
	path := testPath(t)
	listener, err := listen(path, everyone)
	if err != nil {
		t.Fatalf("the socket would not open: %v", err)
	}
	defer listener.Close()

	var named string
	carriesALine(t, listener,
		func() (net.Conn, error) { return net.DialTimeout("unix", path, 5*time.Second) },
		func(connection net.Conn) { named, _ = User(connection) },
	)
	if want := strconv.Itoa(os.Getuid()); named != want {
		t.Errorf("the caller was named %q, want %q", named, want)
	}
}

func TestTheSocketIsOpenToEveryAccount(t *testing.T) {
	path := testPath(t)
	listener, err := listen(path, everyone)
	if err != nil {
		t.Fatalf("the socket would not open: %v", err)
	}
	defer listener.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o666 {
		t.Errorf("the socket is %o, want 666: the peer check decides who stays", mode)
	}
}

// unprivileged is the account the peer check is tried with: root passes any.
func unprivileged() uint32 {
	if uid := os.Getuid(); uid != 0 {
		return uint32(uid)
	}
	return 65534
}

// dialAs connects as account uid, which root takes on one thread for the connect alone.
func dialAs(t *testing.T, path string, uid uint32) net.Conn {
	t.Helper()
	descriptor, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(descriptor), "client")
	defer file.Close()
	connected := make(chan error, 1)
	go func() {
		// Never unlocked: the thread ends with the goroutine and its account with it.
		runtime.LockOSThread()
		if uid != uint32(os.Getuid()) {
			if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, ^uintptr(0), uintptr(uid), ^uintptr(0)); errno != 0 {
				connected <- errno
				return
			}
		}
		connected <- unix.Connect(descriptor, &unix.SockaddrUnix{Name: path})
	}()
	if err := <-connected; err != nil {
		t.Fatalf("account %d could not reach it: %v", uid, err)
	}
	client, err := net.FileConn(file)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestOnlyAnAccountOfThePeopleIsAccepted(t *testing.T) {
	uid := unprivileged()
	for name, test := range map[string]struct {
		people   uidRange
		accepted bool
	}{
		"its own number":      {people: uidRange{low: uid, high: uid}, accepted: true},
		"only numbers above":  {people: uidRange{low: uid + 1, high: ^uint32(0)}},
		"only numbers before": {people: uidRange{low: 0, high: uid - 1}},
	} {
		t.Run(name, func(t *testing.T) {
			path := testPath(t)
			// The temporary directory's parent is closed to other accounts.
			if err := os.Chmod(filepath.Dir(filepath.Dir(path)), 0o755); err != nil {
				t.Fatal(err)
			}
			listener, err := listen(path, test.people)
			if err != nil {
				t.Fatalf("the socket would not open: %v", err)
			}
			defer listener.Close()
			type answer struct {
				connection net.Conn
				err        error
			}
			answers := make(chan answer, 1)
			go func() {
				connection, err := listener.Accept()
				answers <- answer{connection, err}
			}()

			client := dialAs(t, path, uid)
			defer client.Close()
			if !test.accepted {
				_ = client.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := client.Read(make([]byte, 1)); err != io.EOF {
					t.Errorf("the connection was not closed on the caller: %v", err)
				}
				listener.Close()
			}

			select {
			case got := <-answers:
				if got.connection != nil {
					defer got.connection.Close()
				}
				if test.accepted && got.err != nil {
					t.Errorf("an account of the people was turned away: %v", got.err)
				}
				if !test.accepted && (got.connection != nil || !errors.Is(got.err, net.ErrClosed)) {
					t.Errorf("accepted %v with %v, want nothing but the closed listener", got.connection, got.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the listener never answered")
			}
		})
	}
}

func TestALeftoverSocketFileIsReplaced(t *testing.T) {
	path := testPath(t)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	listener, err := listen(path, everyone)
	if err != nil {
		t.Fatalf("a leftover file kept the socket shut: %v", err)
	}
	listener.Close()
}

func TestALiveSocketIsNotTakenOver(t *testing.T) {
	path := testPath(t)
	live, err := listen(path, everyone)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	if second, err := listen(path, everyone); !errors.Is(err, ErrInUse) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("a second listener took the socket over: %v", err)
	}
}

func TestThePeopleAreReadFromLoginDefs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "login.defs")
	content := "# comment\nUID_MIN\t\t 500\nUID_MAX 29999\nGID_MIN 500\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readHumanRange(path); got != (uidRange{500, 29999}) {
		t.Errorf("read %v", got)
	}
	if got := readHumanRange(filepath.Join(t.TempDir(), "missing")); got != (uidRange{1000, 60000}) {
		t.Errorf("without the file, %v", got)
	}
}
