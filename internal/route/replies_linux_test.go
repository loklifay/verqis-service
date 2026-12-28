package route

import (
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// machine puts the test's thread into a namespace of its own with a tunnel up at verqisrep0 and
// 198.51.100.2 on a veth whose far end, in a second namespace, holds the default gateway .1 and a
// public 203.0.113.5. It answers the far namespace. Without the right to make them, the test is skipped.
func machine(t *testing.T) netns.NsHandle {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	runtime.LockOSThread()
	origin, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Skipf("no namespaces here: %v", err)
	}
	outside, err := netns.New()
	if err != nil {
		runtime.UnlockOSThread()
		t.Skipf("no namespaces here: %v", err)
	}
	inside, err := netns.New()
	t.Cleanup(func() {
		_ = netns.Set(origin)
		_ = inside.Close()
		_ = outside.Close()
		_ = origin.Close()
		runtime.UnlockOSThread()
	})
	if err != nil {
		t.Fatal(err)
	}

	far, err := netlink.NewHandleAt(outside)
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	near, err := netlink.NewHandle()
	if err != nil {
		t.Fatal(err)
	}
	defer near.Close()
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "verqiswan0"}, PeerName: "verqiswan1"}
	if err := near.LinkAdd(veth); err != nil {
		t.Fatal(err)
	}
	peer, err := near.LinkByName("verqiswan1")
	if err != nil {
		t.Fatal(err)
	}
	if err := near.LinkSetNsFd(peer, int(outside)); err != nil {
		t.Fatal(err)
	}
	configure(t, far, "verqiswan1", "198.51.100.1/24")
	configure(t, far, "lo", "203.0.113.5/32")
	configure(t, near, "lo", "")
	configure(t, near, "verqiswan0", "198.51.100.2/24")
	if err := near.RouteAdd(&netlink.Route{Gw: net.ParseIP("198.51.100.1")}); err != nil {
		t.Fatal(err)
	}

	if err := near.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "verqisrep0"}}); err != nil {
		t.Fatal(err)
	}
	adapter, err := Find("verqisrep0", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.Apply(Plan{
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.8.1.3/32")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(adapter.Clear)
	return outside
}

func configure(t *testing.T, handle *netlink.Handle, name, address string) {
	t.Helper()
	link, err := handle.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if address != "" {
		parsed, _ := netlink.ParseAddr(address)
		if err := handle.AddrAdd(link, parsed); err != nil {
			t.Fatal(err)
		}
	}
	if err := handle.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
}

// answered says whether a connection from 203.0.113.5 to port 22 here got its
// greeting back.
func answered(t *testing.T, outside netns.NsHandle) bool {
	t.Helper()
	listener, err := net.Listen("tcp4", "198.51.100.2:22")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		_, _ = connection.Write([]byte("hi"))
	}()

	here, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer here.Close()
	if err := netns.Set(outside); err != nil {
		t.Fatal(err)
	}
	dialer := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.5")}}
	connection, err := dialer.Dial("tcp4", "198.51.100.2:22")
	if err := netns.Set(here); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		return false
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	greeting, _ := io.ReadAll(connection)
	return string(greeting) == "hi"
}

func TestAConnectionFromOutsideTheTunnelIsAnsweredPastIt(t *testing.T) {
	outside := machine(t)
	if !answered(t, outside) {
		t.Error("the connection from outside was not answered")
	}

	removeReplies()
	if answered(t, outside) {
		t.Error("answered without the marking: the test proves nothing")
	}
}

func TestTheMarkingAFlushTookIsLaidAgainWhileTheSessionLasts(t *testing.T) {
	outside := machine(t)
	flush := func() {
		connection, err := nftables.New()
		if err != nil {
			t.Fatal(err)
		}
		connection.FlushRuleset()
		if err := connection.Flush(); err != nil {
			t.Fatal(err)
		}
	}

	flush()
	if answered(t, outside) {
		t.Fatal("answered without the marking: the test proves nothing")
	}
	RestandReplies()
	if !answered(t, outside) {
		t.Error("the connection from outside is not answered after the flush")
	}

	removeReplies()
	RestandReplies()
	if answered(t, outside) {
		t.Error("the marking stands after the session")
	}
}

func TestTheMachineItselfStillGoesIntoTheTunnel(t *testing.T) {
	machine(t)
	routes, err := netlink.RouteGet(net.ParseIP("192.0.2.9"))
	if err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName("verqisrep0")
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) == 0 || routes[0].LinkIndex != link.Attrs().Index {
		t.Errorf("an own connection goes by %+v", routes)
	}
}

func TestClearTakesTheMarkingAway(t *testing.T) {
	machine(t)
	adapter, err := Find("verqisrep0", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	adapter.Clear()

	connection, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	tables, err := connection.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		if table.Name == repliesTable {
			t.Error("the table stayed")
		}
	}
}
