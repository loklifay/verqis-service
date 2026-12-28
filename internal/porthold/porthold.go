// Package porthold names the program listening on a local TCP port, so a port
// the service cannot open says who holds it.
package porthold

// Holder is a program with a listening socket on the port asked about.
type Holder struct {
	PID int
	// Name is the image's file name, or the platform's word for the kernel.
	Name string
}

// Of answers false when nothing listens on [port], or the holder cannot be named.
func Of(port uint16) (Holder, bool) {
	if port == 0 {
		return Holder{}, false
	}
	return holderOf(port)
}
