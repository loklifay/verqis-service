package bpf

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// LoadProgram returns the verifier's log in the error, the only way to learn
// why a hand-written program was refused.
func LoadProgram(programType, attachType uint32, name string, instructions []byte) (int, error) {
	// Some helpers are lent only to GPL-compatible programs, hence the dual licence.
	license := []byte("Dual MIT/GPL\x00")
	log := make([]byte, 64*1024)
	attributes := struct {
		programType        uint32
		instructionCount   uint32
		instructions       uint64
		license            uint64
		logLevel           uint32
		logSize            uint32
		logBuffer          uint64
		kernelVersion      uint32
		flags              uint32
		name               [16]byte
		ifindex            uint32
		expectedAttachType uint32
	}{
		programType:        programType,
		instructionCount:   uint32(len(instructions) / 8),
		instructions:       uint64(uintptr(unsafe.Pointer(&instructions[0]))),
		license:            uint64(uintptr(unsafe.Pointer(&license[0]))),
		expectedAttachType: attachType,
	}
	copy(attributes.name[:], name)
	descriptor, errno := loadOnce(unsafe.Pointer(&attributes), unsafe.Sizeof(attributes))
	if errno == 0 {
		return descriptor, nil
	}
	// Retried with the log, as a log too small for the program fails the load.
	attributes.logLevel = 1
	attributes.logSize = uint32(len(log))
	attributes.logBuffer = uint64(uintptr(unsafe.Pointer(&log[0])))
	if descriptor, again := loadOnce(unsafe.Pointer(&attributes), unsafe.Sizeof(attributes)); again == 0 {
		return descriptor, nil
	}
	text := strings.TrimSpace(strings.TrimRight(string(log), "\x00"))
	if text == "" {
		return -1, errno
	}
	return -1, fmt.Errorf("%w: %s", errno, text)
}

// loadAttempts: the verifier gives up with EAGAIN on a pending signal, and the
// Go runtime preempts its threads with one.
const loadAttempts = 5

func loadOnce(attributes unsafe.Pointer, size uintptr) (int, unix.Errno) {
	var errno unix.Errno
	for range loadAttempts {
		var descriptor uintptr
		descriptor, _, errno = unix.Syscall(unix.SYS_BPF, unix.BPF_PROG_LOAD, uintptr(attributes), size)
		if errno != unix.EAGAIN {
			return int(descriptor), errno
		}
	}
	return -1, errno
}

type attachAttributes struct {
	target     uint32
	program    uint32
	attachType uint32
	flags      uint32
}

// Attach takes flags as BPF_PROG_ATTACH does: none replaces what a cgroup
// holds on that hook, BPF_F_ALLOW_MULTI adds beside it.
func Attach(cgroup string, program int, attachType, flags uint32) error {
	return programCall(unix.BPF_PROG_ATTACH, cgroup, program, attachType, flags)
}

func Detach(cgroup string, program int, attachType uint32) error {
	return programCall(unix.BPF_PROG_DETACH, cgroup, program, attachType, 0)
}

func programCall(command uintptr, cgroup string, program int, attachType, flags uint32) error {
	directory, err := unix.Open(cgroup, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(directory)
	attributes := attachAttributes{
		target:     uint32(directory),
		program:    uint32(program),
		attachType: attachType,
		flags:      flags,
	}
	if _, _, errno := unix.Syscall(unix.SYS_BPF, command,
		uintptr(unsafe.Pointer(&attributes)), unsafe.Sizeof(attributes)); errno != 0 {
		return errno
	}
	return nil
}

func CreateMap(mapType, keySize, valueSize, maxEntries uint32) (int, error) {
	attributes := struct {
		mapType    uint32
		keySize    uint32
		valueSize  uint32
		maxEntries uint32
		flags      uint32
	}{mapType, keySize, valueSize, maxEntries, 0}
	descriptor, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_MAP_CREATE,
		uintptr(unsafe.Pointer(&attributes)), unsafe.Sizeof(attributes))
	if errno != 0 {
		return -1, errno
	}
	return int(descriptor), nil
}

type elementAttributes struct {
	descriptor uint32
	_          uint32
	key        uint64
	value      uint64
	flags      uint64
}

func elementCall(command uintptr, descriptor int, key, value []byte, flags uint64) error {
	attributes := elementAttributes{descriptor: uint32(descriptor), flags: flags}
	attributes.key = uint64(uintptr(unsafe.Pointer(&key[0])))
	if value != nil {
		attributes.value = uint64(uintptr(unsafe.Pointer(&value[0])))
	}
	if _, _, errno := unix.Syscall(unix.SYS_BPF, command,
		uintptr(unsafe.Pointer(&attributes)), unsafe.Sizeof(attributes)); errno != 0 {
		return errno
	}
	return nil
}

func Update(descriptor int, key, value []byte, flags uint64) error {
	return elementCall(unix.BPF_MAP_UPDATE_ELEM, descriptor, key, value, flags)
}

func Delete(descriptor int, key []byte) error {
	return elementCall(unix.BPF_MAP_DELETE_ELEM, descriptor, key, nil, 0)
}

func Lookup(descriptor int, key, value []byte) error {
	return elementCall(unix.BPF_MAP_LOOKUP_ELEM, descriptor, key, value, 0)
}

// NextKey writes the key after key into next. A nil key asks for the first.
// ENOENT ends the walk.
func NextKey(descriptor int, key, next []byte) error {
	attributes := elementAttributes{descriptor: uint32(descriptor)}
	if key != nil {
		attributes.key = uint64(uintptr(unsafe.Pointer(&key[0])))
	}
	attributes.value = uint64(uintptr(unsafe.Pointer(&next[0])))
	if _, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_MAP_GET_NEXT_KEY,
		uintptr(unsafe.Pointer(&attributes)), unsafe.Sizeof(attributes)); errno != 0 {
		return errno
	}
	return nil
}

// LookupBatch reads up to count entries into keys and values, packed by the
// map's sizes, as BPF_MAP_LOOKUP_BATCH does (Linux 5.6). A nil cursor starts the
// walk, next receives where the following call starts, and ENOENT ends it.
func LookupBatch(descriptor int, cursor, next, keys, values []byte, count uint32) (uint32, error) {
	attributes := struct {
		inBatch   uint64
		outBatch  uint64
		keys      uint64
		values    uint64
		count     uint32
		mapFD     uint32
		elemFlags uint64
		flags     uint64
	}{
		outBatch: uint64(uintptr(unsafe.Pointer(&next[0]))),
		keys:     uint64(uintptr(unsafe.Pointer(&keys[0]))),
		values:   uint64(uintptr(unsafe.Pointer(&values[0]))),
		count:    count,
		mapFD:    uint32(descriptor),
	}
	if cursor != nil {
		attributes.inBatch = uint64(uintptr(unsafe.Pointer(&cursor[0])))
	}
	_, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_MAP_LOOKUP_BATCH,
		uintptr(unsafe.Pointer(&attributes)), unsafe.Sizeof(attributes))
	if errno != 0 {
		return attributes.count, errno
	}
	return attributes.count, nil
}

// AttachedProgram is open: the caller closes Descriptor.
type AttachedProgram struct {
	Descriptor int
	Name       string
}

// Attached lists what sits on one hook of a cgroup, by name, so a service that
// died holding its programs there can find and detach them.
func Attached(cgroup string, attachType uint32) ([]AttachedProgram, error) {
	directory, err := unix.Open(cgroup, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(directory)

	ids := make([]uint32, 64)
	query := struct {
		target      uint32
		attachType  uint32
		queryFlags  uint32
		attachFlags uint32
		programIDs  uint64
		count       uint32
		_           uint32
	}{
		target:     uint32(directory),
		attachType: attachType,
		programIDs: uint64(uintptr(unsafe.Pointer(&ids[0]))),
		count:      uint32(len(ids)),
	}
	if _, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_PROG_QUERY,
		uintptr(unsafe.Pointer(&query)), unsafe.Sizeof(query)); errno != 0 {
		return nil, errno
	}

	programs := make([]AttachedProgram, 0, query.count)
	for _, id := range ids[:query.count] {
		byID := struct {
			id        uint32
			nextID    uint32
			openFlags uint32
		}{id: id}
		descriptor, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_PROG_GET_FD_BY_ID,
			uintptr(unsafe.Pointer(&byID)), unsafe.Sizeof(byID))
		if errno != 0 {
			continue
		}
		programs = append(programs, AttachedProgram{
			Descriptor: int(descriptor),
			Name:       programName(int(descriptor)),
		})
	}
	return programs, nil
}

// bpf_prog_info.name sits at 64, after the fields every kernel since 4.15 has.
const programNameOffset = 64

func programName(descriptor int) string {
	info := make([]byte, 256)
	request := struct {
		descriptor uint32
		length     uint32
		info       uint64
	}{uint32(descriptor), uint32(len(info)), uint64(uintptr(unsafe.Pointer(&info[0])))}
	if _, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_OBJ_GET_INFO_BY_FD,
		uintptr(unsafe.Pointer(&request)), unsafe.Sizeof(request)); errno != 0 {
		return ""
	}
	name := info[programNameOffset : programNameOffset+16]
	if end := strings.IndexByte(string(name), 0); end >= 0 {
		name = name[:end]
	}
	return string(name)
}
