package tunnel

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"verqis-service/internal/awgtunnel"
	"verqis-service/internal/dnsroute"
	"verqis-service/internal/route"
	"verqis.local/wgextras"
)

// Statistics is what the UAPI of a running tunnel tells about it. The counters
// are cumulative — the speed is arithmetic the client does on the deltas.
type Statistics struct {
	ReceivedBytes uint64
	SentBytes     uint64
	LastHandshake time.Time

	// SelectorReceivedBytes and SelectorSentBytes are what of the counters above
	// went by other servers than the session's own.
	SelectorReceivedBytes uint64
	SelectorSentBytes     uint64

	// Endpoint is the peer address the tunnel talks to, entrance included, read by hopping.
	Endpoint netip.AddrPort

	// PeerKey names the endpoint's peer, needed to write the endpoint back.
	PeerKey string

	// Hop is where the entrance has got to, decided on these counters.
	Hop wgextras.HopState

	// Names is what the session's resolver was asked, zero where none is raised.
	Names dnsroute.Counts

	// CoverBytes is what cover cost, already taken out of the counters above.
	// CoverAnswering is unknown, answering or not answering.
	CoverBytes     uint64
	CoverAnswering int

	// What left past the tunnel, estimated from the physical link, zero if unread.
	BypassReceivedBytes uint64
	BypassSentBytes     uint64

	// Where the post-quantum exchange stands, as [pqpsk.State]. For XRay 4 or 5 it is
	// a hybrid or classical key share of REALITY.
	PostQuantum int

	// InterfaceSizes are what the adapter carries now, read off the machine, zero if unread.
	InterfaceSizes route.Sizes

	// Sampled is when the counters were read, with its monotonic reading: the
	// client's speed is the difference over the time between two samples.
	Sampled time.Time
}

const uapiTimeout = 2 * time.Second

// countersRequest leaves out the peer's allowed IPs, which a reading every
// second does not need.
const countersRequest = awgtunnel.CountersOperation + "\n"

// uapiConnection is the pipe or socket to the running tunnel, held open: IpcHandle
// answers commands in a loop, one frame each. Only the monitor goroutine
// touches it, so there is no lock.
type uapiConnection struct {
	connection net.Conn
	reader     *bufio.Reader

	// readings is a connection of its own, as a device request hands its connection over for good.
	readings *uapiConnection
}

// read asks for the counters. A failed connection is dropped for the next tick to redial.
func (u *uapiConnection) read() (Statistics, error) {
	if u.readings == nil {
		u.readings = &uapiConnection{}
	}
	return u.readings.exchange(countersRequest)
}

// newPort asks the carrier for [awgtunnel.PortOperation] on the readings'
// connection, which answers the carrier's own operations.
func (u *uapiConnection) newPort() error {
	if u.readings == nil {
		u.readings = &uapiConnection{}
	}
	_, err := u.readings.exchange(awgtunnel.PortOperation + "\n")
	return err
}

// moveEndpoint points the tunnel at the peer's new endpoint. update_only keeps
// a stale key from creating an empty second peer. Nothing else about the peer
// changes, so a hop costs no handshake.
func (u *uapiConnection) moveEndpoint(peer string, endpoint netip.AddrPort) error {
	_, err := u.exchange(fmt.Sprintf(
		"set=1\npublic_key=%s\nupdate_only=true\nendpoint=%s\n\n",
		peer, endpoint,
	))
	return err
}

func (u *uapiConnection) set(lines string) error {
	_, err := u.exchange("set=1\n" + lines + "\n")
	return err
}

// exchange sends one request, dialling if needed, and reads its answer frame
// whatever the request, or later readings fall a frame out of step. A failure
// drops the connection.
func (u *uapiConnection) exchange(request string) (Statistics, error) {
	if u.connection == nil {
		if err := u.dial(); err != nil {
			return Statistics{}, err
		}
	}
	answer, err := u.ask(request)
	if err != nil {
		u.close()
		return Statistics{}, err
	}
	return answer, nil
}

func (u *uapiConnection) ask(request string) (Statistics, error) {
	if err := u.connection.SetDeadline(time.Now().Add(uapiTimeout)); err != nil {
		return Statistics{}, err
	}
	if _, err := io.WriteString(u.connection, request); err != nil {
		return Statistics{}, err
	}
	return ParseUAPI(u.reader)
}

func (u *uapiConnection) dial() error {
	connection, err := dialUAPI()
	if err != nil {
		return err
	}
	u.connection = connection
	u.reader = bufio.NewReader(connection)
	return nil
}

func (u *uapiConnection) close() {
	if u.readings != nil {
		u.readings.close()
	}
	if u.connection != nil {
		_ = u.connection.Close()
		u.connection = nil
		u.reader = nil
	}
}

// ParseUAPI reads one get=1 or [countersRequest] answer up to its blank line,
// summing every peer's counters and keeping the newest handshake. The connection
// stays open, so reading to EOF would never return.
func ParseUAPI(reader *bufio.Reader) (Statistics, error) {
	var reading wgextras.Reading
	var failure error
	for {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			// No key a reading takes is that long.
			if err = skipLine(reader); err != nil {
				return Statistics{}, err
			}
			continue
		}
		if err != nil {
			return Statistics{}, err
		}
		if line = bytes.TrimRight(line, "\r\n"); len(line) == 0 {
			// A refusal is returned only at the blank line, to keep the frames in step.
			if failure != nil {
				return Statistics{}, failure
			}
			return Statistics{
				ReceivedBytes: reading.Received,
				SentBytes:     reading.Sent,
				LastHandshake: reading.Handshake,
				Endpoint:      reading.Endpoint,
				PeerKey:       reading.PeerKey,
			}, nil
		}

		key, value, found := bytes.Cut(line, []byte("="))
		if !found {
			continue
		}
		switch string(key) {
		case "errno":
			if number(string(value)) != 0 {
				failure = fmt.Errorf("uapi returned errno %s", value)
			}
		case "public_key", "endpoint", "rx_bytes", "tx_bytes",
			"last_handshake_time_sec", "last_handshake_time_nsec":
			reading.Take(string(key), string(value))
		}
	}
}

func skipLine(reader *bufio.Reader) error {
	for {
		_, err := reader.ReadSlice('\n')
		if !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
	}
}

func number(value string) uint64 {
	parsed, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return 0
	}
	return parsed
}
