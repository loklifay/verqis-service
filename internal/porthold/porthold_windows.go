package porthold

import (
	"errors"
	"path/filepath"

	"golang.org/x/sys/windows"

	"verqis-service/internal/logging"
	"verqis-service/internal/tcptable"
)

// The kernel's own listeners, HTTP.sys among them, answer as process 4.
const systemPID = 4

func holderOf(port uint16) (Holder, bool) {
	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		listeners, err := tcptable.Listeners(family)
		if err != nil {
			logging.Printf("port holder: the listener table of family %d did not arrive: %v", family, err)
			continue
		}
		for listening, process := range listeners {
			if listening == port {
				return named(int(process)), true
			}
		}
	}
	return Holder{}, false
}

func named(pid int) Holder {
	if pid == systemPID {
		return Holder{PID: pid, Name: "System"}
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return Holder{PID: pid}
	}
	defer windows.CloseHandle(handle)
	for _, length := range []uint32{windows.MAX_PATH, 32 * 1024} {
		buffer := make([]uint16, length)
		written := length
		err = windows.QueryFullProcessImageName(handle, 0, &buffer[0], &written)
		if err == nil {
			return Holder{PID: pid, Name: filepath.Base(windows.UTF16ToString(buffer[:written]))}
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			break
		}
	}
	return Holder{PID: pid}
}
