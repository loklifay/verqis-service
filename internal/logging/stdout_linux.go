package logging

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// stdoutLimit is the maxsize of the logrotate file the install writes.
const (
	stdoutLimit = 10 << 20
	stdoutKept  = 1 << 20
)

// TrimStdout keeps the newest lines of the file OpenRC, dinit or SysV append stdout
// to once it is past [stdoutLimit], before anything is written: logrotate may be absent.
func TrimStdout() error {
	return trimAppended(os.Stdout, stdoutLimit, stdoutKept)
}

// trimAppended leaves alone anything but a regular file opened to append, where
// cutting it under the writer would leave a hole in front of the next line.
func trimAppended(file *os.File, limit, kept int64) error {
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_APPEND == 0 {
		return nil
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= limit {
		return nil
	}
	newest, err := ReadTail(fmt.Sprintf("/proc/self/fd/%d", file.Fd()), kept)
	if err != nil {
		return fmt.Errorf("the log stdout appends to was not read: %w", err)
	}
	if err := file.Truncate(0); err != nil {
		return fmt.Errorf("the log stdout appends to was not trimmed: %w", err)
	}
	_, err = file.Write(newest)
	return err
}
