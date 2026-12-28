package apptraffic

import (
	"encoding/binary"
	"io"
	"maps"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"verqis-service/internal/bpf"
)

// Needs root, the host's cgroup namespace and kernel 5.10: VERQIS_LIVE_BPF=1 in
// a privileged container started with --cgroupns=host.
func live(t *testing.T) {
	t.Helper()
	if os.Getenv("VERQIS_LIVE_BPF") != "1" {
		t.Skip("set VERQIS_LIVE_BPF=1 as root with the host's cgroups")
	}
}

func ownPrograms(t *testing.T) int {
	t.Helper()
	found := 0
	for _, attachType := range []uint32{unix.BPF_CGROUP_INET_SOCK_CREATE, unix.BPF_CGROUP_INET_INGRESS, unix.BPF_CGROUP_INET_EGRESS} {
		programs, err := bpf.Attached(cgroupRoot, attachType)
		if err != nil {
			t.Fatal(err)
		}
		for _, program := range programs {
			if strings.HasPrefix(program.Name, programPrefix) {
				found++
			}
			unix.Close(program.Descriptor)
		}
	}
	return found
}

func TestLiveTraceCountsASocketOpenedBeforeIt(t *testing.T) {
	live(t)
	// Loopback counts through a port of this process, so the listener stays open.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	early, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer early.Close()
	served, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer served.Close()

	monitor := NewMonitor(func(string) bool { return false })
	defer monitor.Close()
	if _, err := monitor.Read(); err != nil {
		t.Fatal(err)
	}
	if found := ownPrograms(t); found != 3 {
		t.Fatalf("%d counting programs attached, want 3", found)
	}

	payload := make([]byte, 256*1024)
	go func() { _, _ = early.Write(payload) }()
	if _, err := io.ReadFull(served, make([]byte, len(payload))); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)

	reading, err := monitor.Read()
	if err != nil {
		t.Fatal(err)
	}
	executable, _ := os.Executable()
	for _, program := range reading.Programs {
		if program.Path == executable {
			// Both ends are this process.
			if program.Sent < uint64(len(payload)) || program.Received < uint64(len(payload)) {
				t.Fatalf("counted %+v for %d bytes each way", program, len(payload))
			}
			t.Logf("counted %+v", program)
			monitor.Close()
			if found := ownPrograms(t); found != 0 {
				t.Fatalf("%d counting programs left after Close", found)
			}
			return
		}
	}
	t.Fatalf("%s is not among %+v", executable, reading.Programs)
}

func TestLiveUsageReadInBatchesMatchesTheWalk(t *testing.T) {
	live(t)
	usage, err := bpf.CreateMap(unix.BPF_MAP_TYPE_LRU_HASH, usageKeySize, usageValueSize, usageEntries)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(usage)
	key := make([]byte, usageKeySize)
	value := make([]byte, usageValueSize)
	put := func(id uint32, received, sent uint64) {
		binary.NativeEndian.PutUint32(key, id)
		binary.NativeEndian.PutUint64(value[receivedOffset:], received)
		binary.NativeEndian.PutUint64(value[sentOffset:], sent)
		if err := bpf.Update(usage, key, value, unix.BPF_ANY); err != nil {
			t.Fatal(err)
		}
	}
	// Several batches' worth.
	const entries = 3000
	for id := uint32(1); id <= entries; id++ {
		put(id, uint64(id)*10, uint64(id))
	}
	read := func(poll *usagePoll) map[uint32]Usage {
		moved := map[uint32]Usage{}
		poll.run(func(id uint32, usage Usage) {
			counted := moved[id]
			counted.Received += usage.Received
			counted.Sent += usage.Sent
			moved[id] = counted
		}, nil)
		return moved
	}

	batched := newUsagePoll(usage)
	walked := newUsagePoll(usage)
	walked.batches = false
	first := read(batched)
	if !batched.batches {
		t.Fatal("the kernel refused a batch")
	}
	if len(first) != entries || !reflect.DeepEqual(first, read(walked)) {
		t.Fatalf("a batched poll read %d entries unlike the walk", len(first))
	}
	if first[42] != (Usage{Received: 420, Sent: 42}) {
		t.Fatalf("entry 42 read as %+v", first[42])
	}

	put(7, 70+500, 7+5)
	want := make(map[uint32]Usage, entries)
	for id := range first {
		want[id] = Usage{}
	}
	want[7] = Usage{Received: 500, Sent: 5}
	second := read(batched)
	if !batched.batches {
		t.Fatal("the second poll fell back to the walk")
	}
	for name, moved := range map[string]map[uint32]Usage{"batched": second, "walked": read(walked)} {
		if len(moved) != len(want) || moved[7] != want[7] {
			t.Fatalf("the %s second poll read %d entries of %d, entry 7 moved %+v", name, len(moved), len(want), moved[7])
		}
		if !maps.Equal(moved, want) {
			t.Fatalf("the %s second poll moved an entry that stood still", name)
		}
	}
}

func TestLiveUsageOfAnEmptyMapIsReadInABatch(t *testing.T) {
	live(t)
	usage, err := bpf.CreateMap(unix.BPF_MAP_TYPE_LRU_HASH, usageKeySize, usageValueSize, usageEntries)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(usage)
	poll := newUsagePoll(usage)

	poll.run(func(id uint32, moved Usage) { t.Errorf("entry %d moved %+v", id, moved) }, nil)

	if !poll.batches {
		t.Fatal("an empty map was taken for one without batches")
	}
}

func TestLiveLeftoversOfADeadServiceAreDetached(t *testing.T) {
	live(t)
	trace, err := startTrace(newCounter(openProcess, func(string) bool { return false }, platformRules), func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	defer trace.stop()

	detachLeftovers()

	if found := ownPrograms(t); found != 0 {
		t.Fatalf("%d counting programs survived", found)
	}
}

// fakeUsage is a usage map the poll walks one key at a time.
type fakeUsage struct {
	entries map[uint32][3]uint64
	// restart answers the first key after every key, as an evicted cursor does.
	restart bool
}

func (f *fakeUsage) poll() *usagePoll {
	poll := newUsagePoll(-1)
	poll.batches = false
	poll.nextKey = func(key, next []byte) error {
		ids := slices.Sorted(maps.Keys(f.entries))
		at := 0
		if key != nil && !f.restart {
			at, _ = slices.BinarySearch(ids, binary.NativeEndian.Uint32(key)+1)
		}
		if at == len(ids) {
			return unix.ENOENT
		}
		binary.NativeEndian.PutUint32(next, ids[at])
		return nil
	}
	poll.lookup = func(key, value []byte) error {
		entry, ok := f.entries[binary.NativeEndian.Uint32(key)]
		if !ok {
			return unix.ENOENT
		}
		binary.NativeEndian.PutUint64(value[receivedOffset:], entry[0])
		binary.NativeEndian.PutUint64(value[sentOffset:], entry[1])
		binary.NativeEndian.PutUint64(value[bornOffset:], entry[2])
		return nil
	}
	return poll
}

func received(poll *usagePoll) map[uint32]uint64 {
	moved := map[uint32]uint64{}
	poll.run(func(id uint32, usage Usage) {
		moved[id] += usage.Received
	}, nil)
	return moved
}

func TestAnEntryEvictedAndMadeAgainIsCountedFromNothing(t *testing.T) {
	usage := &fakeUsage{entries: map[uint32][3]uint64{7: {1000, 0, 1}}}
	poll := usage.poll()
	received(poll)

	// Made again after the eviction, and past the old total by the first read.
	usage.entries[7] = [3]uint64{1500, 0, 2}
	if got := received(poll)[7]; got != 1500 {
		t.Fatalf("moved %d, want 1500", got)
	}
	usage.entries[7] = [3]uint64{1600, 0, 2}
	if got := received(poll)[7]; got != 100 {
		t.Fatalf("moved %d, want 100", got)
	}
}

func TestAnEntryTheMapNoLongerHoldsIsForgotten(t *testing.T) {
	usage := &fakeUsage{entries: map[uint32][3]uint64{1: {10, 0, 1}, 2: {20, 0, 1}}}
	poll := usage.poll()
	received(poll)

	delete(usage.entries, 1)
	received(poll)

	if _, held := poll.last[1]; held || len(poll.last) != 1 {
		t.Fatalf("last holds %v", poll.last)
	}
}

func TestAWalkThatKeepsBeginningAgainEnds(t *testing.T) {
	usage := &fakeUsage{entries: map[uint32][3]uint64{1: {10, 0, 1}, 2: {20, 0, 1}}}
	poll := usage.poll()
	received(poll)

	usage.restart = true
	received(poll)
	if len(poll.last) != 2 {
		t.Fatalf("an unfinished walk forgot entries: %v", poll.last)
	}

	done := make(chan struct{})
	close(done)
	walked := 0
	poll.nextKey = func(key, next []byte) error {
		walked++
		binary.NativeEndian.PutUint32(next, 1)
		return nil
	}
	poll.run(func(uint32, Usage) {}, done)
	if walked != 0 {
		t.Fatalf("a stopped walk asked for %d keys", walked)
	}
}

func entranceOf(t *testing.T, address net.Addr) uint16 {
	t.Helper()
	return portOf(t, address)
}
