package apptraffic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"verqis-service/internal/bpf"
)

var (
	platformTrace tracer = startTrace
	platformOpen  opener = openProcess
	platformRules        = rules{casedPaths: true}
)

// cgroupRoot is a variable so a test can name a mount of its own.
var cgroupRoot = "/sys/fs/cgroup"

// programPrefix names every program the trace attaches, so a service that died
// holding them is cleaned up by the next one.
const programPrefix = "verqis_count"

const (
	// owners: socket cookie → tgid, written when a socket is created.
	ownersEntries = 1 << 16
	// usage: tgid → received and sent bytes.
	usageEntries = 1 << 14

	// Usage value layout: received, sent, creation time, which tells an evicted and recreated entry.
	receivedOffset = 0
	sentOffset     = 8
	bornOffset     = 16

	pollEvery = time.Second

	// LOOPBACK_IFINDEX. Packets to the machine's own addresses take it too.
	loopbackInterface = 1

	// Offsets in __sk_buff.
	skbLength    = 0
	skbInterface = 40
)

type hook struct {
	attachType uint32
	program    int
}

// startTrace needs kernel 5.10: sock_create gets the socket cookie and the
// current tgid from then on.
// Nothing ends the programs but the stop, so ended is never told.
func startTrace(counter *Counter, _ func(error)) (source, error) {
	add := func(id uint32, moved Usage) { counter.Add(id, time.Time{}, moved) }
	detachLeftovers()

	owners, err := bpf.CreateMap(unix.BPF_MAP_TYPE_LRU_HASH, 8, 4, ownersEntries)
	if err != nil {
		return source{}, fmt.Errorf("the owners map was not created: %w", err)
	}
	usage, err := bpf.CreateMap(unix.BPF_MAP_TYPE_LRU_HASH, usageKeySize, usageValueSize, usageEntries)
	if err != nil {
		unix.Close(owners)
		return source{}, fmt.Errorf("the usage map was not created: %w", err)
	}

	entrances, err := newEntrances()
	if err != nil {
		unix.Close(owners)
		unix.Close(usage)
		return source{}, fmt.Errorf("the map of the service's ports was not created: %w", err)
	}
	entrances.refresh()

	var hooks []hook
	release := func() {
		for _, attached := range hooks {
			_ = bpf.Detach(cgroupRoot, attached.program, attached.attachType)
			unix.Close(attached.program)
		}
		unix.Close(owners)
		unix.Close(usage)
		unix.Close(entrances.ports)
	}
	for _, wanted := range []struct {
		programType, attachType uint32
		assemble                func() ([]byte, error)
	}{
		{unix.BPF_PROG_TYPE_CGROUP_SOCK, unix.BPF_CGROUP_INET_SOCK_CREATE, func() ([]byte, error) { return ownerProgram(owners) }},
		{unix.BPF_PROG_TYPE_CGROUP_SKB, unix.BPF_CGROUP_INET_INGRESS, func() ([]byte, error) { return usageProgram(owners, usage, entrances.ports, receivedOffset) }},
		{unix.BPF_PROG_TYPE_CGROUP_SKB, unix.BPF_CGROUP_INET_EGRESS, func() ([]byte, error) { return usageProgram(owners, usage, entrances.ports, sentOffset) }},
	} {
		instructions, err := wanted.assemble()
		if err != nil {
			release()
			return source{}, err
		}
		program, err := bpf.LoadProgram(wanted.programType, wanted.attachType, programPrefix, instructions)
		if err != nil {
			release()
			return source{}, fmt.Errorf("a counting program did not load: %w", err)
		}
		// Beside the split's own program and whatever systemd attaches.
		if err := bpf.Attach(cgroupRoot, program, wanted.attachType, unix.BPF_F_ALLOW_MULTI); err != nil {
			unix.Close(program)
			release()
			return source{}, fmt.Errorf("a counting program did not attach: %w", err)
		}
		hooks = append(hooks, hook{wanted.attachType, program})
	}

	seedOwners(owners)

	done := make(chan struct{})
	var stopped sync.WaitGroup
	stopped.Add(1)
	go func() {
		defer stopped.Done()
		poll := newUsagePoll(usage)
		ticker := time.NewTicker(pollEvery)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				entrances.refresh()
				poll.run(add, done)
			}
		}
	}()

	return source{stop: func() {
		close(done)
		stopped.Wait()
		release()
	}}, nil
}

// ownerProgram sets owners[cookie] = tgid and returns 1.
func ownerProgram(owners int) ([]byte, error) {
	var program bpf.Assembler
	program.Op(bpf.OpCall, 0, 0, 0, bpf.FuncGetSocketCookie)
	program.Op(bpf.OpStoreDW, bpf.R10, bpf.R0, -8, 0)
	program.Op(bpf.OpCall, 0, 0, 0, bpf.FuncGetCurrentPidTgid)
	program.Op(bpf.OpRshImm, bpf.R0, 0, 0, 32)
	program.Op(bpf.OpStoreW, bpf.R10, bpf.R0, -12, 0)
	program.LoadMap(bpf.R1, owners)
	program.Op(bpf.OpMovReg, bpf.R2, bpf.R10, 0, 0)
	program.Op(bpf.OpAddImm, bpf.R2, 0, 0, -8)
	program.Op(bpf.OpMovReg, bpf.R3, bpf.R10, 0, 0)
	program.Op(bpf.OpAddImm, bpf.R3, 0, 0, -12)
	program.Op(bpf.OpMovImm, bpf.R4, 0, 0, unix.BPF_ANY)
	program.Op(bpf.OpCall, 0, 0, 0, bpf.FuncMapUpdateElem)
	program.Op(bpf.OpMovImm, bpf.R0, 0, 0, 1)
	program.Op(bpf.OpExit, 0, 0, 0, 0)
	return program.Bytes()
}

// usageProgram adds skb->len to usage[owners[cookie]] at offset. A socket with
// no known owner is let through uncounted, and so is a loopback packet with
// neither port among entrances.
func usageProgram(owners, usage, entrances int, offset int16) ([]byte, error) {
	var program bpf.Assembler
	program.Op(bpf.OpMovReg, bpf.R6, bpf.R1, 0, 0)
	program.Op(bpf.OpLoadW, bpf.R1, bpf.R6, skbInterface, 0)
	program.Jump(bpf.OpJneImm, bpf.R1, loopbackInterface, "count")
	skipUnlessEntrance(&program, entrances)
	program.Label("count")
	program.Op(bpf.OpMovReg, bpf.R1, bpf.R6, 0, 0)
	program.Op(bpf.OpCall, 0, 0, 0, bpf.FuncGetSocketCookie)
	program.Op(bpf.OpStoreDW, bpf.R10, bpf.R0, -8, 0)
	program.LoadMap(bpf.R1, owners)
	program.Op(bpf.OpMovReg, bpf.R2, bpf.R10, 0, 0)
	program.Op(bpf.OpAddImm, bpf.R2, 0, 0, -8)
	program.Op(bpf.OpCall, 0, 0, 0, bpf.FuncMapLookupElem)
	program.Jump(bpf.OpJeqImm, bpf.R0, 0, "out")
	program.Op(bpf.OpLoadW, bpf.R1, bpf.R0, 0, 0)
	program.Op(bpf.OpStoreW, bpf.R10, bpf.R1, -12, 0)
	program.LoadMap(bpf.R1, usage)
	program.Op(bpf.OpMovReg, bpf.R2, bpf.R10, 0, 0)
	program.Op(bpf.OpAddImm, bpf.R2, 0, 0, -12)
	program.Op(bpf.OpCall, 0, 0, 0, bpf.FuncMapLookupElem)
	program.Jump(bpf.OpJneImm, bpf.R0, 0, "add")
	program.Op(bpf.OpStoreImm, bpf.R10, 0, -40, 0)
	program.Op(bpf.OpStoreImm, bpf.R10, 0, -32, 0)
	program.Op(bpf.OpCall, 0, 0, 0, bpf.FuncKtimeGetNs)
	program.Op(bpf.OpStoreDW, bpf.R10, bpf.R0, -24, 0)
	program.LoadMap(bpf.R1, usage)
	program.Op(bpf.OpMovReg, bpf.R2, bpf.R10, 0, 0)
	program.Op(bpf.OpAddImm, bpf.R2, 0, 0, -12)
	program.Op(bpf.OpMovReg, bpf.R3, bpf.R10, 0, 0)
	program.Op(bpf.OpAddImm, bpf.R3, 0, 0, -40)
	program.Op(bpf.OpMovImm, bpf.R4, 0, 0, unix.BPF_NOEXIST)
	program.Op(bpf.OpCall, 0, 0, 0, bpf.FuncMapUpdateElem)
	program.LoadMap(bpf.R1, usage)
	program.Op(bpf.OpMovReg, bpf.R2, bpf.R10, 0, 0)
	program.Op(bpf.OpAddImm, bpf.R2, 0, 0, -12)
	program.Op(bpf.OpCall, 0, 0, 0, bpf.FuncMapLookupElem)
	program.Jump(bpf.OpJeqImm, bpf.R0, 0, "out")
	program.Label("add")
	program.Op(bpf.OpLoadW, bpf.R1, bpf.R6, skbLength, 0)
	program.Op(bpf.OpAtomicDW, bpf.R0, bpf.R1, offset, 0)
	program.Label("out")
	program.Op(bpf.OpMovImm, bpf.R0, 0, 0, 1)
	program.Op(bpf.OpExit, 0, 0, 0, 0)
	return program.Bytes()
}

// skipUnlessEntrance jumps to "count" when either port of the packet in R6 is
// among entrances and to "out" otherwise. The ports are read from the packet:
// an unconnected UDP socket does not know the remote one.
func skipUnlessEntrance(program *bpf.Assembler, entrances int) {
	const (
		nextHeader  = -3
		firstByte   = -4
		source      = -8
		destination = -6
	)
	load := func(into int16, length int32) {
		program.Op(bpf.OpMovReg, bpf.R1, bpf.R6, 0, 0)
		program.Op(bpf.OpMovReg, bpf.R3, bpf.R10, 0, 0)
		program.Op(bpf.OpAddImm, bpf.R3, 0, 0, int32(into))
		program.Op(bpf.OpMovImm, bpf.R4, 0, 0, length)
		program.Op(bpf.OpCall, 0, 0, 0, bpf.FuncSkbLoadBytes)
		program.Jump(bpf.OpJneImm, bpf.R0, 0, "out")
	}
	program.Op(bpf.OpMovImm, bpf.R2, 0, 0, 0)
	load(firstByte, 1)
	// An IPv4 header says its own length, an IPv6 one is 40 bytes.
	program.Op(bpf.OpLoadB, bpf.R2, bpf.R10, firstByte, 0)
	program.Op(bpf.OpMovReg, bpf.R1, bpf.R2, 0, 0)
	program.Op(bpf.OpRshImm, bpf.R1, 0, 0, 4)
	program.Op(bpf.OpAndImm, bpf.R2, 0, 0, 0xf)
	program.Op(bpf.OpLshImm, bpf.R2, 0, 0, 2)
	program.Jump(bpf.OpJneImm, bpf.R1, 6, "ports")
	program.Op(bpf.OpMovImm, bpf.R2, 0, 0, 6)
	load(nextHeader, 1)
	program.Op(bpf.OpLoadB, bpf.R1, bpf.R10, nextHeader, 0)
	program.Op(bpf.OpMovImm, bpf.R2, 0, 0, 40)
	program.Jump(bpf.OpJneImm, bpf.R1, 0, "ports")
	// TCP the kernel gathers past 64 KB carries a hop-by-hop header of 8 bytes.
	program.Op(bpf.OpMovImm, bpf.R2, 0, 0, 48)
	program.Label("ports")
	load(source, 4)
	for _, port := range []int32{source, destination} {
		program.LoadMap(bpf.R1, entrances)
		program.Op(bpf.OpMovReg, bpf.R2, bpf.R10, 0, 0)
		program.Op(bpf.OpAddImm, bpf.R2, 0, 0, port)
		program.Op(bpf.OpCall, 0, 0, 0, bpf.FuncMapLookupElem)
		program.Jump(bpf.OpJneImm, bpf.R0, 0, "count")
	}
	program.Op(bpf.OpMovImm, bpf.R0, 0, 0, 0)
	program.Jump(bpf.OpJeqImm, bpf.R0, 0, "out")
}

// usagePoll hands on what each tgid moved since the last poll, reading the map
// in batches. An entry read twice in one poll adds nothing the second time.
type usagePoll struct {
	usage   int
	last    map[uint32]usageSeen
	round   uint64
	keys    []byte
	values  []byte
	batches bool

	nextKey func(key, next []byte) error
	lookup  func(key, value []byte) error
}

// usageSeen is an entry as a poll last read it. round is that poll's.
type usageSeen struct {
	moved [2]uint64
	born  uint64
	round uint64
}

// usageBatch entries a call: a hash bucket is read whole, and one larger than
// this refuses the batch.
const usageBatch = 256

func newUsagePoll(usage int) *usagePoll {
	return &usagePoll{
		usage:   usage,
		last:    map[uint32]usageSeen{},
		keys:    make([]byte, usageBatch*usageKeySize),
		values:  make([]byte, usageBatch*usageValueSize),
		batches: true,
		nextKey: func(key, next []byte) error { return bpf.NextKey(usage, key, next) },
		lookup:  func(key, value []byte) error { return bpf.Lookup(usage, key, value) },
	}
}

const (
	usageKeySize   = 4
	usageValueSize = 24
)

// walkLimit bounds a walk the kernel keeps beginning again: a key evicted under
// the cursor sends it back to the first.
const walkLimit = 2 * usageEntries

// kernelNotSupported is the kernel's own ENOTSUPP, answered for a map with no
// batch operations. x/sys names only the libc ones.
const kernelNotSupported = unix.Errno(524)

// run forgets the entries a whole read did not meet: the map evicted them.
func (p *usagePoll) run(add func(id uint32, moved Usage), done <-chan struct{}) {
	p.round++
	whole := false
	if p.batches {
		err := p.batched(add)
		whole = err == nil
		if errors.Is(err, unix.EINVAL) || errors.Is(err, kernelNotSupported) {
			p.batches = false
		}
	}
	if !whole {
		whole = p.oneByOne(add, done)
	}
	if !whole {
		return
	}
	for id, seen := range p.last {
		if seen.round != p.round {
			delete(p.last, id)
		}
	}
}

func (p *usagePoll) batched(add func(id uint32, moved Usage)) error {
	// The cursor of a hash map is a bucket number.
	var cursor, next [4]byte
	var from []byte
	for {
		count, err := bpf.LookupBatch(p.usage, from, next[:], p.keys, p.values, usageBatch)
		if err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
		for index := range int(count) {
			p.take(
				p.keys[index*usageKeySize:(index+1)*usageKeySize],
				p.values[index*usageValueSize:(index+1)*usageValueSize],
				add,
			)
		}
		if err != nil {
			return nil
		}
		cursor = next
		from = cursor[:]
	}
}

// oneByOne answers whether it walked to the end.
func (p *usagePoll) oneByOne(add func(id uint32, moved Usage), done <-chan struct{}) bool {
	key := make([]byte, usageKeySize)
	next := make([]byte, usageKeySize)
	value := make([]byte, usageValueSize)
	var cursor []byte
	for range walkLimit {
		select {
		case <-done:
			return false
		default:
		}
		if err := p.nextKey(cursor, next); err != nil {
			return errors.Is(err, unix.ENOENT)
		}
		copy(key, next)
		cursor = key
		if p.lookup(key, value) != nil {
			continue
		}
		p.take(key, value, add)
	}
	return false
}

// take counts an entry born since the last read from nothing.
func (p *usagePoll) take(key, value []byte, add func(id uint32, moved Usage)) {
	id := binary.NativeEndian.Uint32(key)
	now := usageSeen{
		moved: [2]uint64{binary.NativeEndian.Uint64(value[receivedOffset:]), binary.NativeEndian.Uint64(value[sentOffset:])},
		born:  binary.NativeEndian.Uint64(value[bornOffset:]),
		round: p.round,
	}
	before := p.last[id]
	if before.born != now.born {
		before.moved = [2]uint64{}
	}
	add(id, Usage{Received: grown(before.moved[0], now.moved[0]), Sent: grown(before.moved[1], now.moved[1])})
	p.last[id] = now
}

// grown counts a total below the last one from nothing.
func grown(before, now uint64) uint64 {
	if now >= before {
		return now - before
	}
	return now
}

// seedOwners names the owners of sockets opened before the trace: a browser's
// long-lived connections would otherwise go uncounted.
func seedOwners(owners int) {
	cookies := map[uint32]uint64{}
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		for _, dump := range []func(uint8) ([]*netlink.Socket, error){netlink.SocketDiagTCP, netlink.SocketDiagUDP} {
			sockets, err := dump(family)
			if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
				continue
			}
			for _, socket := range sockets {
				cookies[socket.INode] = uint64(socket.ID.Cookie[0]) | uint64(socket.ID.Cookie[1])<<32
			}
		}
	}
	if len(cookies) == 0 {
		return
	}
	key := make([]byte, 8)
	value := make([]byte, 4)
	for inode, tgid := range socketOwners() {
		cookie, ok := cookies[inode]
		if !ok {
			continue
		}
		binary.NativeEndian.PutUint64(key, cookie)
		binary.NativeEndian.PutUint32(value, tgid)
		_ = bpf.Update(owners, key, value, unix.BPF_NOEXIST)
	}
}

// socketOwners maps socket inodes to the process holding them, from /proc.
func socketOwners() map[uint32]uint32 {
	owners := map[uint32]uint32{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return owners
	}
	for _, entry := range entries {
		tgid, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil {
			continue
		}
		descriptors := filepath.Join("/proc", entry.Name(), "fd")
		files, err := os.ReadDir(descriptors)
		if err != nil {
			continue
		}
		for _, file := range files {
			target, err := os.Readlink(filepath.Join(descriptors, file.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			inode, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]"), 10, 32)
			if err == nil {
				owners[uint32(inode)] = uint32(tgid)
			}
		}
	}
	return owners
}

// detachLeftovers removes what a service that died attached: cgroup programs
// outlive the process that attached them.
func detachLeftovers() {
	for _, attachType := range []uint32{unix.BPF_CGROUP_INET_SOCK_CREATE, unix.BPF_CGROUP_INET_INGRESS, unix.BPF_CGROUP_INET_EGRESS} {
		programs, err := bpf.Attached(cgroupRoot, attachType)
		if err != nil {
			continue
		}
		for _, program := range programs {
			if strings.HasPrefix(program.Name, programPrefix) {
				_ = bpf.Detach(cgroupRoot, program.Descriptor, attachType)
			}
			unix.Close(program.Descriptor)
		}
	}
}
