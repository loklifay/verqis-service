package tunnel

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"

	"verqis-service/internal/awgtunnel"
)

// What a running tunnel answers to `get=1`, trimmed to the keys that matter.
const uapiAnswer = `private_key=0000000000000000000000000000000000000000000000000000000000000000
listen_port=51820
public_key=1111111111111111111111111111111111111111111111111111111111111111
preshared_key=0000000000000000000000000000000000000000000000000000000000000000
endpoint=203.0.113.10:55424
last_handshake_time_sec=1755800000
last_handshake_time_nsec=0
tx_bytes=2048
rx_bytes=4096
persistent_keepalive_interval=25
public_key=2222222222222222222222222222222222222222222222222222222222222222
endpoint=203.0.113.11:55424
last_handshake_time_sec=1755800100
tx_bytes=1
rx_bytes=2
errno=0

`

func TestParseUAPISumsPeers(t *testing.T) {
	statistics, err := ParseUAPI(bufio.NewReader(strings.NewReader(uapiAnswer)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if statistics.ReceivedBytes != 4098 {
		t.Errorf("rx = %d, want 4098", statistics.ReceivedBytes)
	}
	if statistics.SentBytes != 2049 {
		t.Errorf("tx = %d, want 2049", statistics.SentBytes)
	}
	if want := time.Unix(1755800100, 0); !statistics.LastHandshake.Equal(want) {
		t.Errorf("handshake = %v, want the newest one %v", statistics.LastHandshake, want)
	}
}

func TestParseUAPIWithoutHandshake(t *testing.T) {
	statistics, err := ParseUAPI(bufio.NewReader(
		strings.NewReader("rx_bytes=0\ntx_bytes=148\nlast_handshake_time_sec=0\nerrno=0\n\n"),
	))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !statistics.LastHandshake.IsZero() {
		t.Errorf("handshake = %v, want none", statistics.LastHandshake)
	}
	if statistics.SentBytes != 148 {
		t.Errorf("tx = %d, want 148", statistics.SentBytes)
	}
}

func TestParseUAPIPairsTheEndpointWithItsPeer(t *testing.T) {
	statistics, err := ParseUAPI(bufio.NewReader(strings.NewReader(uapiAnswer)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if want := netip.MustParseAddrPort("203.0.113.11:55424"); statistics.Endpoint != want {
		t.Errorf("endpoint = %v, want %v", statistics.Endpoint, want)
	}
	if want := strings.Repeat("2", 64); statistics.PeerKey != want {
		t.Errorf("peer = %q, want the key the endpoint was listed under", statistics.PeerKey)
	}
}

func TestParseUAPINamesNoPeerWithoutAnEndpoint(t *testing.T) {
	statistics, err := ParseUAPI(bufio.NewReader(strings.NewReader(
		"public_key=" + strings.Repeat("1", 64) + "\nrx_bytes=0\ntx_bytes=0\nerrno=0\n\n",
	)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if statistics.PeerKey != "" {
		t.Errorf("peer = %q, want none until there is an endpoint to go with it", statistics.PeerKey)
	}
	if statistics.Endpoint.IsValid() {
		t.Errorf("endpoint = %v, want none", statistics.Endpoint)
	}
}

func TestMoveEndpointStatesTheAddressAndNothingElse(t *testing.T) {
	ours, theirs := net.Pipe()
	defer ours.Close()
	defer theirs.Close()

	connection := &uapiConnection{connection: ours, reader: bufio.NewReader(ours)}
	peer := strings.Repeat("1", 64)
	done := make(chan error, 1)
	go func() {
		done <- connection.moveEndpoint(peer, netip.MustParseAddrPort("203.0.113.10:20050"))
	}()

	request := readRequest(t, theirs)
	if _, err := io.WriteString(theirs, "errno=0\n\n"); err != nil {
		t.Fatalf("could not answer: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, line := range []string{
		"set=1\n",
		"public_key=" + peer + "\n",
		"update_only=true\n",
		"endpoint=203.0.113.10:20050\n",
	} {
		if !strings.Contains(request, line) {
			t.Errorf("request %q does not carry %q", request, line)
		}
	}
	if !strings.HasSuffix(request, "\n\n") {
		t.Errorf("request %q does not end its frame", request)
	}
	for _, forbidden := range []string{
		"private_key", "preshared_key", "allowed_ip", "replace_peers",
		"replace_allowed_ips", "remove=", "persistent_keepalive_interval",
	} {
		if strings.Contains(request, forbidden) {
			t.Errorf("request %q touches %q, which a hop must leave alone", request, forbidden)
		}
	}
}

// The engine parses the value numerically, so the second family needs brackets.
func TestMoveEndpointBracketsTheSecondFamily(t *testing.T) {
	ours, theirs := net.Pipe()
	defer ours.Close()
	defer theirs.Close()

	connection := &uapiConnection{connection: ours, reader: bufio.NewReader(ours)}
	done := make(chan error, 1)
	go func() {
		done <- connection.moveEndpoint(
			strings.Repeat("1", 64),
			netip.MustParseAddrPort("[2001:db8::1]:20050"),
		)
	}()

	request := readRequest(t, theirs)
	if _, err := io.WriteString(theirs, "errno=0\n\n"); err != nil {
		t.Fatalf("could not answer: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(request, "endpoint=[2001:db8::1]:20050\n") {
		t.Errorf("request %q does not carry a bracketed address", request)
	}
}

func TestMoveEndpointReportsARefusal(t *testing.T) {
	ours, theirs := net.Pipe()
	defer ours.Close()
	defer theirs.Close()

	connection := &uapiConnection{connection: ours, reader: bufio.NewReader(ours)}
	done := make(chan error, 1)
	go func() {
		done <- connection.moveEndpoint(
			strings.Repeat("1", 64),
			netip.MustParseAddrPort("203.0.113.10:20050"),
		)
	}()

	readRequest(t, theirs)
	if _, err := io.WriteString(theirs, "errno=1\n\n"); err != nil {
		t.Fatalf("could not answer: %v", err)
	}
	if err := <-done; err == nil {
		t.Error("a refused command was reported as a hop")
	}
	if connection.connection != nil {
		t.Error("the connection was kept after it failed")
	}
}

func readRequest(t *testing.T, connection net.Conn) string {
	t.Helper()
	if err := connection.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("could not set a deadline: %v", err)
	}
	buffer := make([]byte, 512)
	read, err := connection.Read(buffer)
	if err != nil {
		t.Fatalf("could not read the request: %v", err)
	}
	return string(buffer[:read])
}

func TestParseUAPIReportsErrno(t *testing.T) {
	if _, err := ParseUAPI(bufio.NewReader(strings.NewReader("errno=1\n\n"))); err == nil {
		t.Error("a failed request was reported as success")
	}
}

func TestParseUAPITakesOneFrameAndLeavesTheNext(t *testing.T) {
	reader := bufio.NewReader(strings.NewReader(uapiAnswer + uapiAnswer))

	for attempt := 1; attempt <= 2; attempt++ {
		statistics, err := ParseUAPI(reader)
		if err != nil {
			t.Fatalf("answer %d: %v", attempt, err)
		}
		if statistics.ReceivedBytes != 4098 {
			t.Errorf("answer %d: rx = %d, want 4098", attempt, statistics.ReceivedBytes)
		}
	}
}

func TestParseUAPIStaysInStepAfterARefusal(t *testing.T) {
	reader := bufio.NewReader(strings.NewReader("errno=1\n\n" + uapiAnswer))

	if _, err := ParseUAPI(reader); err == nil {
		t.Fatal("a failed request was reported as success")
	}
	statistics, err := ParseUAPI(reader)
	if err != nil {
		t.Fatalf("the answer after a refusal: %v", err)
	}
	if statistics.SentBytes != 2049 {
		t.Errorf("tx = %d, want 2049", statistics.SentBytes)
	}
}

func TestParseUAPISkipsALineLongerThanItsBuffer(t *testing.T) {
	long := "allowed_ip=" + strings.Repeat("1", 3*4096) + "\n"
	reader := bufio.NewReader(strings.NewReader(long + uapiAnswer + long + uapiAnswer))

	for attempt := 1; attempt <= 2; attempt++ {
		statistics, err := ParseUAPI(reader)
		if err != nil {
			t.Fatalf("answer %d: %v", attempt, err)
		}
		if statistics.ReceivedBytes != 4098 {
			t.Errorf("answer %d: rx = %d, want 4098", attempt, statistics.ReceivedBytes)
		}
	}
}

func TestParseUAPIRefusesATruncatedAnswer(t *testing.T) {
	reader := bufio.NewReader(strings.NewReader("rx_bytes=4096\ntx_bytes=20"))

	if _, err := ParseUAPI(reader); err == nil {
		t.Error("half an answer was reported as a reading")
	}
}

// blockingAfter answers once and then blocks, as the tunnel's pipe does while it
// waits for the next command.
type blockingAfter struct {
	answer  *strings.Reader
	blocked chan struct{}
}

func (r *blockingAfter) Read(buffer []byte) (int, error) {
	if r.answer.Len() > 0 {
		return r.answer.Read(buffer)
	}
	close(r.blocked)
	select {}
}

func TestParseUAPIStopsAtTheEndOfTheAnswer(t *testing.T) {
	reader := &blockingAfter{answer: strings.NewReader(uapiAnswer), blocked: make(chan struct{})}

	done := make(chan Statistics, 1)
	go func() {
		statistics, err := ParseUAPI(bufio.NewReader(reader))
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		done <- statistics
	}()

	select {
	case statistics := <-done:
		if statistics.ReceivedBytes != 4098 {
			t.Errorf("rx = %d, want 4098", statistics.ReceivedBytes)
		}
	case <-reader.blocked:
		t.Fatal("the answer was read past its end, which on a live pipe blocks until the deadline")
	case <-time.After(time.Second):
		t.Fatal("parsing did not finish")
	}
}

// A change hands its connection to the device for good, so the readings keep
// one of their own that the tunnel service answers.
func TestAReadingAfterAChangeIsStillAnswered(t *testing.T) {
	engine := device.NewDevice(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	defer engine.Close()
	peer := strings.Repeat("2", 64)
	if err := engine.IpcSet("private_key=" + strings.Repeat("1", 64) + "\npublic_key=" + peer + "\nendpoint=203.0.113.10:55424\n"); err != nil {
		t.Fatal(err)
	}
	connect := func() *uapiConnection {
		ours, theirs := net.Pipe()
		t.Cleanup(func() { ours.Close() })
		go awgtunnel.ServeUAPI(engine, theirs, nil)
		return &uapiConnection{connection: ours, reader: bufio.NewReader(ours)}
	}
	uapi := connect()
	uapi.readings = connect()

	if _, err := uapi.read(); err != nil {
		t.Fatalf("the first reading failed: %v", err)
	}
	if err := uapi.moveEndpoint(peer, netip.MustParseAddrPort("203.0.113.20:55424")); err != nil {
		t.Fatalf("the change failed: %v", err)
	}
	statistics, err := uapi.read()
	if err != nil {
		t.Fatalf("the reading after the change failed: %v", err)
	}
	if statistics.PeerKey != peer {
		t.Errorf("peer = %q, want the device's", statistics.PeerKey)
	}
}

// BenchmarkParseUAPI reads an answer whose peer carries 20 000 prefixes, the
// size of a large site list routed by address.
func BenchmarkParseUAPI(b *testing.B) {
	var answer strings.Builder
	answer.WriteString(strings.TrimSuffix(uapiAnswer, "\n"))
	for index := range 20000 {
		fmt.Fprintf(&answer, "allowed_ip=10.%d.%d.0/24\n", index/256%256, index%256)
	}
	answer.WriteString("\n")
	frame := answer.String()
	source := strings.NewReader(frame)
	reader := bufio.NewReader(source)

	b.ReportAllocs()
	for b.Loop() {
		source.Reset(frame)
		reader.Reset(source)
		if _, err := ParseUAPI(reader); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkStatisticsReading is one monitor tick end to end: the tunnel service
// writes its answer, the pipe carries it and the service parses it.
func BenchmarkStatisticsReading(b *testing.B) {
	for _, prefixes := range []int{0, 20000} {
		b.Run(fmt.Sprintf("prefixes=%d", prefixes), func(b *testing.B) {
			engine := device.NewDevice(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
			defer engine.Close()
			var config strings.Builder
			fmt.Fprintf(&config, "private_key=%s\npublic_key=%s\nendpoint=203.0.113.10:55424\n", strings.Repeat("1", 64), strings.Repeat("2", 64))
			for index := range prefixes {
				fmt.Fprintf(&config, "allowed_ip=10.%d.%d.0/24\n", index/256%256, index%256)
			}
			if err := engine.IpcSet(config.String()); err != nil {
				b.Fatal(err)
			}

			ours, theirs := net.Pipe()
			defer ours.Close()
			go awgtunnel.ServeUAPI(engine, theirs, nil)
			counted := &countingConn{Conn: ours}
			uapi := &uapiConnection{readings: &uapiConnection{connection: counted, reader: bufio.NewReader(counted)}}

			b.ReportAllocs()
			for b.Loop() {
				if _, err := uapi.read(); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(counted.read)/float64(b.N), "B/answer")
		})
	}
}

type countingConn struct {
	net.Conn
	read int
}

func (c *countingConn) Read(buffer []byte) (int, error) {
	count, err := c.Conn.Read(buffer)
	c.read += count
	return count, err
}
