package xray

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amnezia-tun2socks/v2/metadata"
)

// elsewhere is an address no test reaches: the outbounds redirect what goes there.
var elsewhere = netip.MustParseAddrPort("198.51.100.7:80")

// namedOutbounds is a core listening on the port it answers, which sends the flows
// of [program] to [chosen] and every other to [rest].
func namedOutbounds(t *testing.T, program, chosen, rest string) int {
	t.Helper()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	_ = free.Close()
	outbound := func(tag, target string) string {
		return fmt.Sprintf(
			`{"tag":%q,"protocol":"freedom","settings":{"redirect":%q,"finalRules":[{"action":"allow"}]}}`, tag, target)
	}
	running, err := startCore(fmt.Appendf(nil, `{"log":{"loglevel":"none"},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"udp":true,"ip":"127.0.0.1"}}],
		"outbounds":[%s,%s],
		"routing":{"rules":[{"process":[%q],"outboundTag":"chosen"}]}}`,
		port, outbound("rest", rest), outbound("chosen", chosen), program))
	if err != nil {
		t.Fatalf("the core would not start: %v", err)
	}
	t.Cleanup(func() { _ = running.Close() })
	return port
}

// saying is a server of both networks on one port that answers [word] to whoever speaks first.
func saying(t *testing.T, word string) string {
	t.Helper()
	stream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stream.Close() })
	datagrams, err := net.ListenPacket("udp", stream.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = datagrams.Close() })
	go func() {
		for {
			connection, err := stream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				if _, err := bufio.NewReader(connection).ReadString('\n'); err == nil {
					_, _ = fmt.Fprintf(connection, "HTTP/1.0 200 OK\r\n\r\n%s", word)
				}
			}()
		}
	}()
	go func() {
		buffer := make([]byte, 64)
		for {
			_, from, err := datagrams.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = datagrams.WriteTo([]byte(word), from)
		}
	}()
	return stream.Addr().String()
}

// heldFlow is the source of a flow the program curl holds open until the test ends.
func heldFlow(t *testing.T, network string) netip.AddrPort {
	t.Helper()
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("no curl to open a flow with")
	}
	heard := make(chan net.Addr, 1)
	var target string
	if network == "tcp" {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			if connection, err := listener.Accept(); err == nil {
				heard <- connection.RemoteAddr()
				_, _ = io.Copy(io.Discard, connection)
			}
		}()
		target = "http://" + listener.Addr().String()
	} else {
		listener, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			if _, from, err := listener.ReadFrom(make([]byte, 512)); err == nil {
				heard <- from
			}
		}()
		target = "tftp://" + listener.LocalAddr().String() + "/held"
	}
	ctx, cancel := context.WithCancel(t.Context())
	command := exec.CommandContext(ctx, curl, "-s", "-m", "60", target)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = command.Wait()
	})
	select {
	case from := <-heard:
		return netip.MustParseAddrPort(from.String())
	case <-time.After(20 * time.Second):
		t.Fatalf("curl opened no %s flow", network)
		return netip.AddrPort{}
	}
}

func relayed(t *testing.T, port int) *attributed {
	t.Helper()
	address, err := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	way, err := newAttributed(address)
	if err != nil {
		t.Fatal(err)
	}
	return way
}

func TestARelayedFlowIsItsProgramsAndNotTheServices(t *testing.T) {
	chosen, rest := saying(t, "chosen"), saying(t, "rest")
	for _, test := range []struct{ program, want string }{
		{"curl", "chosen"},
		{"self/", "rest"},
	} {
		way := relayed(t, namedOutbounds(t, test.program, chosen, rest))

		t.Run("tcp under a rule for "+test.program, func(t *testing.T) {
			source := heldFlow(t, "tcp")
			connection, err := way.DialContext(t.Context(), &metadata.Metadata{
				Network: metadata.TCP, SrcIP: source.Addr(), SrcPort: source.Port(), DstIP: elsewhere.Addr(), DstPort: elsewhere.Port(),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close()
			_ = connection.SetDeadline(time.Now().Add(20 * time.Second))
			_, _ = io.WriteString(connection, "GET / HTTP/1.0\r\n\r\n")
			answer, _ := io.ReadAll(connection)
			if !strings.HasSuffix(string(answer), test.want) {
				t.Errorf("the flow went to %q, want %q", answer, test.want)
			}
		})

		t.Run("udp under a rule for "+test.program, func(t *testing.T) {
			source := heldFlow(t, "udp")
			association, err := way.DialUDP(&metadata.Metadata{
				Network: metadata.UDP, SrcIP: source.Addr(), SrcPort: source.Port(), DstIP: elsewhere.Addr(), DstPort: elsewhere.Port(),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer association.Close()
			_ = association.SetDeadline(time.Now().Add(20 * time.Second))
			if _, err := association.WriteTo([]byte("ask\n"), net.UDPAddrFromAddrPort(elsewhere)); err != nil {
				t.Fatal(err)
			}
			buffer := make([]byte, 512)
			count, _, err := association.ReadFrom(buffer)
			if err != nil || string(buffer[:count]) != test.want {
				t.Errorf("the datagram went to %q (%v), want %q", buffer[:count], err, test.want)
			}
		})
	}
}

func TestAClosedFlowLeavesNoSourceBehind(t *testing.T) {
	way := relayed(t, namedOutbounds(t, "curl", saying(t, "chosen"), saying(t, "rest")))
	flow := &metadata.Metadata{
		SrcIP: netip.MustParseAddr("10.8.0.2"), SrcPort: 4000, DstIP: elsewhere.Addr(), DstPort: elsewhere.Port(),
	}
	connection, err := way.DialContext(t.Context(), flow)
	if err != nil {
		t.Fatal(err)
	}
	association, err := way.DialUDP(flow)
	if err != nil {
		t.Fatal(err)
	}
	for network, local := range map[string]net.Addr{"tcp": connection.LocalAddr(), "udp": association.LocalAddr()} {
		port := netip.MustParseAddrPort(local.String()).Port()
		if ip, from := flowOrigins.of(network, "127.0.0.1", port); ip != "10.8.0.2" || from != 4000 {
			t.Errorf("an open %s flow comes from %s:%d, want its own source", network, ip, from)
		}
	}

	_ = connection.Close()
	_ = association.Close()
	for network, local := range map[string]net.Addr{"tcp": connection.LocalAddr(), "udp": association.LocalAddr()} {
		port := netip.MustParseAddrPort(local.String()).Port()
		if ip, from := flowOrigins.of(network, "127.0.0.1", port); ip != "127.0.0.1" || from != port {
			t.Errorf("a closed %s flow still comes from %s:%d", network, ip, from)
		}
	}
}
