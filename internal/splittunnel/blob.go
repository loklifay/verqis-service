package splittunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf16"
)

// Sizes of the driver's structures as a 64-bit C compiler lays them out.
const (
	sizeT = 8

	configurationHeaderSize = 2 * sizeT // NumEntries, TotalLength
	configurationEntrySize  = 16        // SIZE_T offset, USHORT length, padding
	processHeaderSize       = 2 * sizeT // NumEntries, TotalLength
	processEntrySize        = 32        // two HANDLEs, SIZE_T offset, USHORT length, padding
	ipConfigurationSize     = 4 + 4 + 16 + 16

	queryAnswerSplitAt = 2 * sizeT       // after ProcessId, ParentProcessId
	queryAnswerNameAt  = 2*sizeT + 2 + 2 // BOOLEAN Split, padding, USHORT length

	// QueryAnswerSize holds any QUERY_PROCESS answer: the driver refuses a buffer
	// shorter than the image name, never truncates it, and the length is a USHORT.
	QueryAnswerSize = queryAnswerNameAt + 0xFFFF
)

var (
	// ErrNoApplications means every path was rejected.
	ErrNoApplications = errors.New("no usable application paths")

	ErrNoProcesses = errors.New("the process snapshot came back empty")

	ErrNoTunnelAddress = errors.New("the tunnel interface has no address")
)

// Process is one entry of the driver's seed snapshot. Every process goes in,
// since a child inherits its parent's state.
type Process struct {
	ID       uint32
	ParentID uint32

	// DevicePath is in device form, empty when unreadable. The entry stays as a possible parent.
	DevicePath string

	// Created is the creation FILETIME, zero when unreadable. It vouches for ParentID and is not sent.
	Created uint64
}

// Addresses is the pair of pairs the driver rebinds sockets between: a registered
// process moves from Tunnel to Internet, whichever of them is really the tunnel.
type Addresses struct {
	TunnelV4   netip.Addr
	InternetV4 netip.Addr
	TunnelV6   netip.Addr
	InternetV6 netip.Addr
}

// ConfigurationBlob packs the application list for SET_CONFIGURATION as
// [header][entry × n][strings]: offsets from the string region, lengths in bytes,
// UTF-16 without terminators.
func ConfigurationBlob(devicePaths []string) ([]byte, error) {
	usable := make([]string, 0, len(devicePaths))
	for _, path := range devicePaths {
		if path != "" {
			usable = append(usable, path)
		}
	}
	if len(usable) == 0 {
		return nil, ErrNoApplications
	}

	return pathTable(usable, configurationHeaderSize, configurationEntrySize, 0), nil
}

// ProcessBlob packs the snapshot for REGISTER_PROCESSES, in the same shape as
// ConfigurationBlob with two identifiers in front of every entry.
func ProcessBlob(processes []Process) ([]byte, error) {
	if len(processes) == 0 {
		return nil, ErrNoProcesses
	}

	paths := make([]string, len(processes))
	for i, process := range processes {
		paths[i] = process.DevicePath
	}
	buffer := pathTable(paths, processHeaderSize, processEntrySize, 2*sizeT)
	for i, process := range processes {
		entry := processHeaderSize + processEntrySize*i
		binary.LittleEndian.PutUint64(buffer[entry:], uint64(process.ID))
		binary.LittleEndian.PutUint64(buffer[entry+sizeT:], uint64(process.ParentID))
	}
	return buffer, nil
}

// pathTable lays [header][entry × n][strings] with each path's offset and
// length at pathAt inside its entry. An empty path keeps both at zero.
func pathTable(paths []string, headerSize, entrySize, pathAt int) []byte {
	encoded := make([][]byte, len(paths))
	total := 0
	for i, path := range paths {
		encoded[i] = utf16Bytes(path)
		total += len(encoded[i])
	}

	stringsAt := headerSize + entrySize*len(paths)
	buffer := make([]byte, stringsAt+total)

	binary.LittleEndian.PutUint64(buffer[0:], uint64(len(paths)))
	binary.LittleEndian.PutUint64(buffer[sizeT:], uint64(len(buffer)))

	offset := 0
	for i, name := range encoded {
		if len(name) == 0 {
			continue
		}
		entry := headerSize + entrySize*i + pathAt
		binary.LittleEndian.PutUint64(buffer[entry:], uint64(offset))
		binary.LittleEndian.PutUint16(buffer[entry+sizeT:], uint16(len(name)))
		copy(buffer[stringsAt+offset:], name)
		offset += len(name)
	}
	return buffer
}

// AddressBlob packs IP_ADDRESSES_CONFIG. A missing IPv6 address is written as
// zeroes, a missing IPv4 one is refused.
func AddressBlob(addresses Addresses) ([]byte, error) {
	if !addresses.TunnelV4.Is4() || !addresses.InternetV4.Is4() {
		return nil, fmt.Errorf("%w: %v and %v",
			ErrNoTunnelAddress, addresses.TunnelV4, addresses.InternetV4)
	}

	buffer := make([]byte, ipConfigurationSize)
	tunnelV4 := addresses.TunnelV4.As4()
	internetV4 := addresses.InternetV4.As4()
	copy(buffer[0:], tunnelV4[:])
	copy(buffer[4:], internetV4[:])
	if addresses.TunnelV6.Is6() && !addresses.TunnelV6.Is4In6() {
		tunnelV6 := addresses.TunnelV6.As16()
		copy(buffer[8:], tunnelV6[:])
	}
	if addresses.InternetV6.Is6() && !addresses.InternetV6.Is4In6() {
		internetV6 := addresses.InternetV6.As16()
		copy(buffer[24:], internetV6[:])
	}
	return buffer, nil
}

// SplitFrom reads ST_QUERY_PROCESS_RESPONSE: whether the driver splits the process.
func SplitFrom(answer []byte) (bool, error) {
	if len(answer) < queryAnswerNameAt {
		return false, fmt.Errorf("a process answer of %d bytes", len(answer))
	}
	name := int(binary.LittleEndian.Uint16(answer[queryAnswerNameAt-2:]))
	if len(answer) < queryAnswerNameAt+name {
		return false, fmt.Errorf("a process answer of %d bytes names %d", len(answer), name)
	}
	return answer[queryAnswerSplitAt] != 0, nil
}

// Inverted swaps the pair, which is all the include mode takes: a registered
// process then lands inside the tunnel.
func (a Addresses) Inverted() Addresses {
	return Addresses{
		TunnelV4:   a.InternetV4,
		InternetV4: a.TunnelV4,
		TunnelV6:   a.InternetV6,
		InternetV6: a.TunnelV6,
	}
}

// DriveResolver maps a drive letter with its colon — `C:` — to the device it
// stands for. On Windows this is QueryDosDeviceW, in a test a map.
type DriveResolver func(letter string) (string, error)

// mupDevice names an image started off a share, by UNC or by a mapped letter alike.
const mupDevice = `\Device\Mup`

// DevicePath turns `C:\Program Files\app.exe` into
// `\Device\HarddiskVolume3\Program Files\app.exe`, the form the driver compares.
func DevicePath(path string, resolve DriveResolver) (string, error) {
	normalized := normalizePath(path)
	if share, found := strings.CutPrefix(normalized, `\\`); found {
		return sharedPath(share)
	}
	parts := splitPath(normalized)
	if len(parts) < 2 || !strings.Contains(parts[0], ":") {
		return "", fmt.Errorf("%q is not a path with a drive letter", normalized)
	}

	device, err := resolve(parts[0])
	if err != nil {
		return "", err
	}
	return strings.Join(append([]string{device}, parts[1:]...), `\`), nil
}

// SharedDevicePath is [DevicePath] for a file on a share, which needs no
// resolver. False for any other path.
func SharedDevicePath(path string) (string, bool) {
	share, found := strings.CutPrefix(normalizePath(path), `\\`)
	if !found {
		return "", false
	}
	device, err := sharedPath(share)
	return device, err == nil
}

// sharedPath is the rest of `\\server\share\app.exe`. A letter mapped in the
// user's session means nothing to this service, so the screen stores the share.
func sharedPath(share string) (string, error) {
	parts := splitPath(share)
	if len(parts) < 3 || parts[0] == "?" || parts[0] == "." {
		return "", errors.New("not a file on a share")
	}
	return strings.Join(append([]string{mupDevice}, parts...), `\`), nil
}

// normalizePath accepts a picker path or a file: URL, `file://server/share/...`
// for a share.
func normalizePath(path string) string {
	trimmed := strings.TrimSpace(path)
	if len(trimmed) >= 5 && strings.EqualFold(trimmed[:5], "file:") {
		rest := trimmed[5:]
		if host, found := strings.CutPrefix(rest, "//"); found && host != "" && host[0] != '/' {
			trimmed = "//" + host
		} else {
			trimmed = strings.TrimLeft(rest, "/")
		}
	}
	return strings.ReplaceAll(trimmed, "/", `\`)
}

func splitPath(path string) []string {
	parts := make([]string, 0, 8)
	for _, part := range strings.Split(path, `\`) {
		if part != "" {
			parts = append(parts, part)
		}
	}
	return parts
}

// utf16Bytes omits the terminator: inside the given length it would become part of the name.
func utf16Bytes(value string) []byte {
	if value == "" {
		return nil
	}
	units := utf16.Encode([]rune(value))
	buffer := make([]byte, 2*len(units))
	for i, unit := range units {
		binary.LittleEndian.PutUint16(buffer[2*i:], unit)
	}
	return buffer
}
