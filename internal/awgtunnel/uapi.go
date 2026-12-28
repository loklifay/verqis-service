package awgtunnel

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// CountersOperation answers each peer's counters, handshake and endpoint as
// `get=1` does, without the allowed IPs: with a country's prefixes the reading
// every second took milliseconds. A connection may ask it again and again.
const CountersOperation = "get_counters=1\n"

// PortOperation moves the sockets that leave the machine onto a new local
// port: a middlebox keeps its verdict per five-tuple.
const PortOperation = "new_port=1\n"

// NewPort reopens the sockets of [dev] on a port the system chooses. The
// device reapplies its mark and the bind its pinning.
func NewPort(dev *device.Device) error { return dev.IpcSet("listen_port=0\n") }

// operations are the requests the service answers itself, by their first
// line. Any other goes to the device.
type operations map[string]func() error

// ServeUAPI answers [connection] as the device does, [CountersOperation] beside
// it, and [PortOperation] with [newPort] unless it is nil.
func ServeUAPI(dev *device.Device, connection net.Conn, newPort func() error) {
	var served operations
	if newPort != nil {
		served = operations{PortOperation: newPort}
	}
	serveUAPI(dev, connection, served)
}

// serveUAPI answers the service's own requests, each with an errno line as
// `set=1` is, until one goes to the device, which then keeps the connection.
func serveUAPI(dev *device.Device, connection net.Conn, served operations) {
	reader := bufio.NewReader(connection)
	for {
		first, err := reader.ReadString('\n')
		if err != nil {
			_ = connection.Close()
			return
		}
		var answer func(io.Writer) error
		if operation, own := served[first]; own {
			answer = func(io.Writer) error { return operation() }
		} else if first == CountersOperation {
			answer = func(body io.Writer) error { return writeCounters(dev, body) }
		} else {
			dev.IpcHandle(&readConn{Conn: connection, reader: io.MultiReader(strings.NewReader(first), reader)})
			return
		}
		if _, err := reader.ReadString('\n'); err != nil {
			_ = connection.Close()
			return
		}
		var body bytes.Buffer
		errno := 0
		if err := answer(&body); err != nil {
			log.Printf("%s failed: %v", strings.TrimSpace(first), err)
			body.Reset()
			errno = 1
		}
		fmt.Fprintf(&body, "errno=%d\n\n", errno)
		if _, err := connection.Write(body.Bytes()); err != nil {
			_ = connection.Close()
			return
		}
	}
}

func writeCounters(dev *device.Device, body io.Writer) error {
	for _, peer := range dev.Counters() {
		if _, err := fmt.Fprintf(body, "public_key=%x\n", peer.PublicKey[:]); err != nil {
			return err
		}
		if peer.Endpoint != "" {
			if _, err := fmt.Fprintf(body, "endpoint=%s\n", peer.Endpoint); err != nil {
				return err
			}
		}
		second := int64(time.Second)
		if _, err := fmt.Fprintf(body,
			"last_handshake_time_sec=%d\nlast_handshake_time_nsec=%d\ntx_bytes=%d\nrx_bytes=%d\n",
			peer.LastHandshakeNano/second, peer.LastHandshakeNano%second, peer.Sent, peer.Received,
		); err != nil {
			return err
		}
	}
	return nil
}

// readConn hands the device a connection whose first line was already read.
type readConn struct {
	net.Conn
	reader io.Reader
}

func (c *readConn) Read(buffer []byte) (int, error) { return c.reader.Read(buffer) }
