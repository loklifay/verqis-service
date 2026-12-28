package apptraffic

import (
	"errors"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

type windowsProcess struct {
	handle  windows.Handle
	path    string
	started time.Time
}

// openProcess keeps SYNCHRONIZE to see the exit. The open handle is what stops
// the id being reused.
// An id nothing holds answers ERROR_INVALID_PARAMETER.
func openProcess(id uint32) (process, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, id)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, errDenied
	}
	if err != nil {
		return nil, err
	}
	path := imagePath(handle)
	if path == "" {
		windows.CloseHandle(handle)
		return nil, errNoImage
	}
	started, _ := lifetime(handle)
	return &windowsProcess{handle: handle, path: path, started: started}, nil
}

func (p *windowsProcess) Path() string { return p.path }

func (p *windowsProcess) Sandboxed() bool { return false }

func (p *windowsProcess) Started() time.Time { return p.started }

func (p *windowsProcess) Ended() time.Time {
	_, ended := lifetime(p.handle)
	return ended
}

// lifetime is on the clock of the trace's event stamps: both are system time.
func lifetime(handle windows.Handle) (started, ended time.Time) {
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(handle, &created, &exited, &kernel, &user) != nil {
		return time.Time{}, time.Time{}
	}
	if exited != (windows.Filetime{}) {
		ended = time.Unix(0, exited.Nanoseconds())
	}
	return time.Unix(0, created.Nanoseconds()), ended
}

func (p *windowsProcess) Exited() bool {
	event, err := windows.WaitForSingleObject(p.handle, 0)
	return err == nil && event == windows.WAIT_OBJECT_0
}

func (p *windowsProcess) Close() { windows.CloseHandle(p.handle) }

func imagePath(handle windows.Handle) string {
	for _, length := range []uint32{windows.MAX_PATH, 32 * 1024} {
		buffer := make([]uint16, length)
		written := length
		err := windows.QueryFullProcessImageName(handle, 0, &buffer[0], &written)
		if err == nil {
			return windows.UTF16ToString(buffer[:written])
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return ""
		}
	}
	return ""
}

// volumes turns the device paths a trace names images by into the drive paths
// an open process answers, so both count under one program. Only the trace's
// thread uses it.
type volumes struct {
	// `\Device\HarddiskVolume3` → `C:`.
	devices map[string]string
}

func newVolumes() *volumes { return &volumes{devices: dosDevices()} }

// win32 asks the drives again on a miss, for a volume mounted since. A path on
// no drive stays as the device names it.
func (v *volumes) win32(native string) string {
	if path, ok := drivePath(v.devices, native); ok {
		return path
	}
	v.devices = dosDevices()
	if path, ok := drivePath(v.devices, native); ok {
		return path
	}
	return native
}

func drivePath(devices map[string]string, native string) (string, bool) {
	const share = `\Device\Mup\`
	if len(native) > len(share) && strings.EqualFold(native[:len(share)], share) {
		return `\\` + native[len(share):], true
	}
	device, rest, found := cutDevice(native)
	if !found {
		return "", false
	}
	for name, drive := range devices {
		if strings.EqualFold(name, device) {
			return drive + rest, true
		}
	}
	return "", false
}

// cutDevice splits `\Device\HarddiskVolume3\Windows\x.exe` after the volume.
func cutDevice(native string) (device, rest string, found bool) {
	const prefix = `\Device\`
	if len(native) <= len(prefix) || !strings.EqualFold(native[:len(prefix)], prefix) {
		return "", "", false
	}
	end := strings.IndexByte(native[len(prefix):], '\\')
	if end < 0 {
		return "", "", false
	}
	end += len(prefix)
	return native[:end], native[end:], true
}

func dosDevices() map[string]string {
	devices := make(map[string]string)
	present, err := windows.GetLogicalDrives()
	if err != nil {
		return devices
	}
	target := make([]uint16, windows.MAX_PATH)
	for letter := range 26 {
		if present&(1<<letter) == 0 {
			continue
		}
		drive := string(rune('A'+letter)) + ":"
		name, err := windows.UTF16PtrFromString(drive)
		if err != nil {
			continue
		}
		if _, err := windows.QueryDosDevice(name, &target[0], uint32(len(target))); err != nil {
			continue
		}
		devices[windows.UTF16ToString(target)] = drive
	}
	return devices
}
