package apptraffic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	platformTrace tracer = startTrace
	platformOpen  opener = openProcess
	platformRules        = rules{heldIDs: true}
)

// Microsoft-Windows-Kernel-Network. Every send and receive event of version 0
// opens with PID, size, both addresses and both ports, the ends in network
// order (Get-WinEvent -ListProvider on Windows 11).
var kernelNetwork = windows.GUID{
	Data1: 0x7dd42a49,
	Data2: 0x5329,
	Data3: 0x4832,
	Data4: [8]byte{0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88},
}

// Microsoft-Windows-Kernel-Process: starts and exits, each with the id and the
// creation time, read through Get-WinEvent -ListProvider on Windows 11.
var kernelProcess = windows.GUID{
	Data1: 0x22fb2cd6,
	Data2: 0x0e7b,
	Data3: 0x422b,
	Data4: [8]byte{0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16},
}

const (
	keywordIPv4    = 0x10
	keywordIPv6    = 0x20
	keywordProcess = 0x10

	eventProcessStart = 1
	eventProcessStop  = 2

	sessionName = "Verqis-AppTraffic"

	wnodeFlagTracedGUID         = 0x00020000
	eventTraceRealTimeMode      = 0x00000100
	eventTraceControlQuery      = 0
	eventTraceControlStop       = 1
	processTraceModeRealTime    = 0x00000100
	processTraceModeEventRecord = 0x10000000
	enableProvider              = 1
	traceLevelInformation       = 4
	clientContextQPC            = 1

	invalidProcessTraceHandle = ^uint64(0)
)

var (
	modadvapi32        = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW    = modadvapi32.NewProc("StartTraceW")
	procControlTraceW  = modadvapi32.NewProc("ControlTraceW")
	procEnableTraceEx2 = modadvapi32.NewProc("EnableTraceEx2")
	procOpenTraceW     = modadvapi32.NewProc("OpenTraceW")
	procProcessTrace   = modadvapi32.NewProc("ProcessTrace")
	procCloseTrace     = modadvapi32.NewProc("CloseTrace")
)

// layout answers whether an event of this id is a datagram's, whether it carries sent bytes and
// how long its addresses are. ok is false for every other event the provider writes.
func layout(id uint16) (datagram, sent bool, address int, ok bool) {
	switch id {
	case 10, 42:
		return id == 42, true, 4, true
	case 11, 43:
		return id == 43, false, 4, true
	case 26, 58:
		return id == 58, true, 16, true
	case 27, 59:
		return id == 59, false, 16, true
	}
	return false, false, 0, false
}

type movement struct {
	process    uint32
	datagram   bool
	moved      Usage
	one, other netip.AddrPort
}

func parseRecord(id uint16, version uint8, data []byte) (movement, bool) {
	const ends = 8
	datagram, sent, address, ok := layout(id)
	ports := ends + 2*address
	if !ok || version != 0 || len(data) < ports+4 {
		return movement{}, false
	}
	end := func(index int) netip.AddrPort {
		from := ends + index*address
		parsed, _ := netip.AddrFromSlice(data[from : from+address])
		return netip.AddrPortFrom(parsed, binary.BigEndian.Uint16(data[ports+2*index:]))
	}
	read := movement{process: binary.LittleEndian.Uint32(data), datagram: datagram, one: end(0), other: end(1)}
	bytes := uint64(binary.LittleEndian.Uint32(data[4:]))
	if sent {
		read.moved.Sent = bytes
	} else {
		read.moved.Received = bytes
	}
	return read, true
}

// parseStart reads the id, creation time and device path of the image from
// a ProcessStart event of versions 0 to 4.
func parseStart(version uint8, data []byte) (process uint32, started int64, image string, ok bool) {
	var created, name int
	switch version {
	case 0:
		created, name = 4, 20
	case 1, 2:
		created, name = 4, 24
	case 3, 4:
		// MandatoryLabel, a SID of eight bytes and four for each sub-authority,
		// comes before the image.
		const label = 48
		if len(data) < label+8 {
			return 0, 0, "", false
		}
		created, name = 12, label+8+4*int(data[label+1])
	default:
		return 0, 0, "", false
	}
	if len(data) < name {
		return 0, 0, "", false
	}
	image, ok = utf16Field(data[name:])
	if !ok {
		return 0, 0, "", false
	}
	return binary.LittleEndian.Uint32(data), int64(binary.LittleEndian.Uint64(data[created:])), image, true
}

// parseStop reads the id, creation and exit times from a ProcessStop event of
// versions 0 to 2.
func parseStop(version uint8, data []byte) (process uint32, started, exited int64, ok bool) {
	created := 4
	switch version {
	case 0, 1:
	case 2:
		created = 12
	default:
		return 0, 0, 0, false
	}
	if len(data) < created+16 {
		return 0, 0, 0, false
	}
	return binary.LittleEndian.Uint32(data), int64(binary.LittleEndian.Uint64(data[created:])),
		int64(binary.LittleEndian.Uint64(data[created+8:])), true
}

// utf16Field reads a string up to its terminating zero.
func utf16Field(data []byte) (string, bool) {
	units := make([]uint16, 0, len(data)/2)
	for index := 0; index+1 < len(data); index += 2 {
		unit := binary.LittleEndian.Uint16(data[index:])
		if unit == 0 {
			return windows.UTF16ToString(units), len(units) > 0
		}
		units = append(units, unit)
	}
	return "", false
}

// traceSink is where the one callback delivers: callbacks made by
// syscall.NewCallback are never freed, so there is a single one per process.
type traceSink struct {
	counter   *Counter
	volumes   *volumes
	entrances *entrances
}

// leaves answers whether the bytes reach a network, by themselves or through
// a port of this process.
func (s *traceSink) leaves(read movement) bool {
	return !staysInside(read.one.Addr(), read.other.Addr()) || s.entrances.either(read.datagram, read.one.Port(), read.other.Port())
}

var (
	sink           atomic.Pointer[traceSink]
	recordCallback = sync.OnceValue(func() uintptr { return syscall.NewCallback(onRecord) })
)

func onRecord(record *eventRecord) uintptr {
	to := sink.Load()
	if to == nil || record.UserData == nil {
		return 0
	}
	data := unsafe.Slice((*byte)(record.UserData), record.UserDataLength)
	descriptor := record.Header.Descriptor
	switch record.Header.ProviderID {
	case kernelNetwork:
		if read, ok := parseRecord(descriptor.ID, descriptor.Version, data); ok && to.leaves(read) {
			to.counter.Add(read.process, stampTime(record.Header.TimeStamp), read.moved)
		}
	case kernelProcess:
		switch descriptor.ID {
		case eventProcessStart:
			if id, started, image, ok := parseStart(descriptor.Version, data); ok {
				to.counter.Began(id, stampTime(started), to.volumes.win32(image))
			}
		case eventProcessStop:
			if id, started, exited, ok := parseStop(descriptor.Version, data); ok {
				to.counter.Exited(id, stampTime(started), stampTime(exited))
			}
		}
	}
	return 0
}

// stampTime reads an event's stamp, which ProcessTrace turns into system time
// whatever clock the session keeps unless asked for the raw one, and a FILETIME
// field of a payload.
func stampTime(stamp int64) time.Time {
	return time.Unix(0, (&windows.Filetime{LowDateTime: uint32(stamp), HighDateTime: uint32(stamp >> 32)}).Nanoseconds())
}

func startTrace(counter *Counter, ended func(error)) (source, error) {
	name, err := windows.UTF16FromString(sessionName)
	if err != nil {
		return source{}, err
	}

	var session uint64
	err = callTrace(procStartTraceW, uintptr(unsafe.Pointer(&session)),
		uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(newProperties())))
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		// A real-time session outlives a service that died holding it.
		_ = controlTrace(0, &name[0])
		err = callTrace(procStartTraceW, uintptr(unsafe.Pointer(&session)),
			uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(newProperties())))
	}
	if err != nil {
		return source{}, fmt.Errorf("the trace did not start: %w", err)
	}
	stopSession := func() { _ = controlTrace(session, nil) }

	err = callTrace(procEnableTraceEx2, uintptr(session), uintptr(unsafe.Pointer(&kernelNetwork)),
		enableProvider, traceLevelInformation, keywordIPv4|keywordIPv6, 0, 0, 0)
	if err != nil {
		stopSession()
		return source{}, fmt.Errorf("the provider was not enabled: %w", err)
	}
	var partial error
	err = callTrace(procEnableTraceEx2, uintptr(session), uintptr(unsafe.Pointer(&kernelProcess)),
		enableProvider, traceLevelInformation, keywordProcess, 0, 0, 0)
	if err != nil {
		partial = fmt.Errorf("process starts are not traced: %w", err)
	}

	logfile := eventTraceLogfile{
		LoggerName:          &name[0],
		ProcessTraceMode:    processTraceModeRealTime | processTraceModeEventRecord,
		EventRecordCallback: recordCallback(),
	}
	opened, _, callErr := procOpenTraceW.Call(uintptr(unsafe.Pointer(&logfile)))
	consumer := uint64(opened)
	if consumer == invalidProcessTraceHandle {
		stopSession()
		return source{}, fmt.Errorf("the trace did not open: %w", callErr)
	}

	sink.Store(&traceSink{counter: counter, volumes: newVolumes(), entrances: newEntrances()})
	done := make(chan struct{})
	var stopping atomic.Bool
	go func() {
		err := callTrace(procProcessTrace, uintptr(unsafe.Pointer(&consumer)), 1, 0, 0)
		asked := stopping.Load()
		// Closed first: whoever is told may be stopping this very trace.
		close(done)
		switch {
		case asked:
		case err != nil:
			ended(fmt.Errorf("the trace ended by itself: %w", err))
		default:
			ended(errors.New("the trace ended by itself"))
		}
	}()

	stop := func() {
		stopping.Store(true)
		// ProcessTrace returns once the session it reads is stopped.
		stopSession()
		// ERROR_CTX_CLOSE_PENDING only says the handle closes after ProcessTrace returns.
		_ = callTrace(procCloseTrace, uintptr(consumer))
		<-done
		sink.Store(nil)
	}
	return source{stop: stop, losses: func() (Losses, error) { return queryLosses(session) }, partial: partial}, nil
}

// queryLosses reads the counters the session keeps of what it could not deliver.
func queryLosses(session uint64) (Losses, error) {
	properties := newProperties()
	err := callTrace(procControlTraceW, uintptr(session), 0,
		uintptr(unsafe.Pointer(properties)), eventTraceControlQuery)
	if err != nil {
		return Losses{}, err
	}
	return Losses{Events: properties.EventsLost, Buffers: properties.RealTimeBuffersLost}, nil
}

func controlTrace(session uint64, name *uint16) error {
	return callTrace(procControlTraceW, uintptr(session), uintptr(unsafe.Pointer(name)),
		uintptr(unsafe.Pointer(newProperties())), eventTraceControlStop)
}

// callTrace turns the ULONG these functions answer into an error.
func callTrace(proc *windows.LazyProc, arguments ...uintptr) error {
	status, _, _ := proc.Call(arguments...)
	if status != 0 {
		return syscall.Errno(status)
	}
	return nil
}

// traceProperties leaves room after EVENT_TRACE_PROPERTIES for the session name,
// which StartTrace copies there and ControlTrace writes back.
type traceProperties struct {
	eventTraceProperties
	loggerName [1024]uint16
}

func newProperties() *traceProperties {
	properties := &traceProperties{}
	properties.Wnode.BufferSize = uint32(unsafe.Sizeof(*properties))
	properties.Wnode.Flags = wnodeFlagTracedGUID
	properties.Wnode.ClientContext = clientContextQPC
	properties.LogFileMode = eventTraceRealTimeMode
	// In kilobytes. The default lets a busy link drop events.
	properties.BufferSize = 64
	properties.MaximumBuffers = 64
	// Seconds: without it a quiet machine holds events until a buffer fills.
	properties.FlushTimer = 1
	properties.LoggerNameOffset = uint32(unsafe.Offsetof(properties.loggerName))
	return properties
}

type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      windows.Handle
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type eventDescriptor struct {
	ID      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type eventHeader struct {
	Size          uint16
	HeaderType    uint16
	Flags         uint16
	EventProperty uint16
	ThreadID      uint32
	ProcessID     uint32
	TimeStamp     int64
	ProviderID    windows.GUID
	Descriptor    eventDescriptor
	ProcessorTime uint64
	ActivityID    windows.GUID
}

type eventRecord struct {
	Header            eventHeader
	BufferContext     uint32
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          unsafe.Pointer
	UserContext       uintptr
}

// eventTrace is EVENT_TRACE, unused in event-record mode but part of the layout.
type eventTrace struct {
	Header           [48]byte
	InstanceID       uint32
	ParentInstanceID uint32
	ParentGUID       windows.GUID
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGUID    windows.GUID
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           windows.Timezoneinformation
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

type eventTraceLogfile struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}
