package route

import (
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"verqis-service/internal/parktest"
	"verqis-service/internal/within"
)

// A lease renewed mid-session writes the network's resolver back over the
// tunnel's. The tunnel's goes back, and the network's newer one is what the
// end of the session restores.
func TestAFileRewrittenUnderTheSessionIsTakenBack(t *testing.T) {
	pointResolvConfAt(t)
	write(t, ResolvConf, "nameserver 192.0.2.1\n")
	tunnel := []netip.Addr{netip.MustParseAddr("10.8.1.1")}
	if err := setLinkDNS(7, tunnel); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { revertLinkDNS(7) })

	if err := os.WriteFile(ResolvConf, []byte("nameserver 198.51.100.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !slices.Equal(nameserversIn(ResolvConf), tunnel) {
		if time.Now().After(deadline) {
			t.Fatalf("resolv.conf still names %v", nameserversIn(ResolvConf))
		}
		time.Sleep(20 * time.Millisecond)
	}

	revertLinkDNS(7)
	want := []netip.Addr{netip.MustParseAddr("198.51.100.53")}
	if got := nameserversIn(ResolvConf); !slices.Equal(got, want) {
		t.Errorf("the session's end restored %v, want the network's latest %v", got, want)
	}
}

// heldReclaim stops every reclaim between its decision and its write until
// release. The first to get there is announced, and so is its write.
type heldReclaim struct {
	entered  chan struct{}
	written  chan struct{}
	released chan struct{}
	once     sync.Once
}

func holdReclaim(t *testing.T) *heldReclaim {
	t.Helper()
	held := &heldReclaim{
		entered:  make(chan struct{}),
		written:  make(chan struct{}),
		released: make(chan struct{}),
	}
	var first sync.Once
	previous := reclaimWrite
	reclaimWrite = func(servers []netip.Addr) error {
		isFirst := false
		first.Do(func() {
			isFirst = true
			close(held.entered)
		})
		<-held.released
		err := replaceResolvConfLocked(servers)
		if isFirst {
			close(held.written)
		}
		return err
	}
	t.Cleanup(func() {
		held.release()
		reclaimWrite = previous
	})
	return held
}

func (h *heldReclaim) release() { h.once.Do(func() { close(h.released) }) }

// revertDuring ends link [index] while the reclaim is held. A revert that does
// not wait for the reclaim is given the time to finish first.
func (h *heldReclaim) revertDuring(t *testing.T, index int) {
	t.Helper()
	select {
	case <-h.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("the rewrite was never reclaimed")
	}
	reverted := make(chan struct{})
	go func() {
		revertLinkDNS(index)
		close(reverted)
	}()
	parktest.Wait(t, "route.revertLinkDNS(", reverted)
	h.release()
	within.Receive(t, reverted, "the revert to finish")
	within.Receive(t, h.written, "the reclaim to write")
}

func waitForServers(t *testing.T, want []netip.Addr) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !slices.Equal(nameserversIn(ResolvConf), want) {
		if time.Now().After(deadline) {
			t.Fatalf("resolv.conf still names %v, want %v", nameserversIn(ResolvConf), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A reclaim that decided while the session still held the file lands before
// the session's end restores it, not after.
func TestAReclaimUnderWayDoesNotOutliveTheSession(t *testing.T) {
	pointResolvConfAt(t)
	write(t, ResolvConf, "nameserver 192.0.2.1\n")
	held := holdReclaim(t)
	if err := setLinkDNS(7, []netip.Addr{netip.MustParseAddr("10.8.1.1")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { revertLinkDNS(7) })

	write(t, ResolvConf, "nameserver 198.51.100.53\n")
	held.revertDuring(t, 7)

	want := []netip.Addr{netip.MustParseAddr("198.51.100.53")}
	if got := nameserversIn(ResolvConf); !slices.Equal(got, want) {
		t.Errorf("after the session's end resolv.conf names %v, want the network's %v", got, want)
	}
}

// While a session moves to the other engine, a reclaim of the engine leaving
// does not write its servers over the one left standing.
func TestAReclaimUnderWayKeepsTheEngineLeftStanding(t *testing.T) {
	pointResolvConfAt(t)
	write(t, ResolvConf, "nameserver 192.0.2.1\n")
	held := holdReclaim(t)
	standing := []netip.Addr{netip.MustParseAddr("10.8.1.1")}
	if err := setLinkDNS(7, standing); err != nil {
		t.Fatal(err)
	}
	if err := setLinkDNS(8, []netip.Addr{netip.MustParseAddr("10.9.1.1")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		revertLinkDNS(8)
		revertLinkDNS(7)
	})

	write(t, ResolvConf, "nameserver 198.51.100.53\n")
	held.revertDuring(t, 8)

	if got := nameserversIn(ResolvConf); !slices.Equal(got, standing) {
		t.Errorf("resolv.conf names %v, want the engine left standing's %v", got, standing)
	}
}

// The session's own write and the watch are not one step. A rewrite between
// them is found once the watch stands.
func TestARewriteBeforeTheWatchIsTakenBack(t *testing.T) {
	pointResolvConfAt(t)
	write(t, ResolvConf, "nameserver 192.0.2.1\n")
	previous := addWatch
	addWatch = func(fd int, path string, mask uint32) (int, error) {
		write(t, ResolvConf, "nameserver 198.51.100.53\n")
		return previous(fd, path, mask)
	}
	t.Cleanup(func() { addWatch = previous })
	tunnel := []netip.Addr{netip.MustParseAddr("10.8.1.1")}
	if err := setLinkDNS(7, tunnel); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { revertLinkDNS(7) })

	waitForServers(t, tunnel)
}

// A refused registration is tried again while the session holds the file.
func TestARefusedWatchIsRegisteredAgain(t *testing.T) {
	pointResolvConfAt(t)
	write(t, ResolvConf, "nameserver 192.0.2.1\n")
	previous := addWatch
	refused := false
	addWatch = func(fd int, path string, mask uint32) (int, error) {
		if !refused {
			refused = true
			return 0, unix.ENOSPC
		}
		return previous(fd, path, mask)
	}
	t.Cleanup(func() { addWatch = previous })
	tunnel := []netip.Addr{netip.MustParseAddr("10.8.1.1")}
	if err := setLinkDNS(7, tunnel); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { revertLinkDNS(7) })

	write(t, ResolvConf, "nameserver 198.51.100.53\n")
	waitForServers(t, tunnel)
}

// An overflowed queue names no file, and whatever it lost is looked at anyway.
func TestAnOverflowLooksAtTheFile(t *testing.T) {
	pointResolvConfAt(t)
	tunnel := []netip.Addr{netip.MustParseAddr("10.8.1.1")}
	write(t, ResolvConf, "nameserver 198.51.100.53\n")
	linkDNSMutex.Lock()
	linkDNS[7] = linkResolvers{how: byFile, servers: tunnel}
	linkDNSMutex.Unlock()
	noteWritten(tunnel)
	t.Cleanup(func() {
		linkDNSMutex.Lock()
		delete(linkDNS, 7)
		linkDNSMutex.Unlock()
	})
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	overflow := unix.InotifyEvent{Wd: -1, Mask: unix.IN_Q_OVERFLOW}
	if _, err := writer.Write(unsafe.Slice((*byte)(unsafe.Pointer(&overflow)), unix.SizeofInotifyEvent)); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	reclaim := &debounced{}
	t.Cleanup(reclaim.stop)

	readEvents(reader, "resolv.conf", reclaim)
	_ = reader.Close()

	waitForServers(t, tunnel)
}

// A rewrite the session ends before reclaiming is the network's latest word,
// and stays.
func TestARewriteTheSessionEndsBeforeReclaimingStays(t *testing.T) {
	pointResolvConfAt(t)
	write(t, ResolvConf, "nameserver 192.0.2.1\n")
	if err := setLinkDNS(7, []netip.Addr{netip.MustParseAddr("10.8.1.1")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { revertLinkDNS(7) })

	write(t, ResolvConf, "nameserver 198.51.100.53\n")
	revertLinkDNS(7)

	want := []netip.Addr{netip.MustParseAddr("198.51.100.53")}
	if got := nameserversIn(ResolvConf); !slices.Equal(got, want) {
		t.Errorf("after the session's end resolv.conf names %v, want the network's %v", got, want)
	}
}

// A rewrite that could not be kept is not written over: the end of the session
// would bring back the file from before it.
func TestARewriteThatCouldNotBeKeptIsLeftAlone(t *testing.T) {
	pointResolvConfAt(t)
	write(t, ResolvConf, "nameserver 192.0.2.1\n")
	refused := make(chan struct{})
	var once sync.Once
	previous := saveRewritten
	saveRewritten = func() error {
		once.Do(func() { close(refused) })
		return unix.ENOSPC
	}
	t.Cleanup(func() { saveRewritten = previous })
	if err := setLinkDNS(7, []netip.Addr{netip.MustParseAddr("10.8.1.1")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { revertLinkDNS(7) })

	write(t, ResolvConf, "nameserver 198.51.100.53\n")
	select {
	case <-refused:
	case <-time.After(3 * time.Second):
		t.Fatal("the rewrite was never looked at")
	}
	revertLinkDNS(7)

	want := []netip.Addr{netip.MustParseAddr("198.51.100.53")}
	if got := nameserversIn(ResolvConf); !slices.Equal(got, want) {
		t.Errorf("after the session's end resolv.conf names %v, want the network's %v", got, want)
	}
}
