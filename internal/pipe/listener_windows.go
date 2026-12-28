// Package pipe is the named pipe between the unprivileged application and the
// service.
package pipe

import (
	"net"

	"github.com/amnezia-vpn/amneziawg-go/v3/ipc/namedpipe"
	"golang.org/x/sys/windows"
)

const Path = `\\.\pipe\VerqisService`

// securityDescriptor gives SYSTEM, administrators and the creator full access, interactive users read and
// write without FILE_APPEND_DATA: on a pipe it is FILE_CREATE_PIPE_INSTANCE, and any account could answer for
// the service. The owner is left to the creator, as naming one needs a privilege a hand-started run lacks.
const securityDescriptor = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)"

func Listen() (net.Listener, error) {
	return listen(Path)
}

// listen takes the path so a test can open a pipe of its own.
func listen(path string) (net.Listener, error) {
	descriptor, err := windows.SecurityDescriptorFromString(securityDescriptor)
	if err != nil {
		return nil, err
	}
	return (&namedpipe.ListenConfig{SecurityDescriptor: descriptor}).Listen(path)
}
