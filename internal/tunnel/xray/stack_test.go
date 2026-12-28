package xray

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amnezia-tun2socks/v2/core"
	"github.com/amnezia-vpn/amnezia-tun2socks/v2/core/adapter"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestTheGateRefusesIPv6BeforeTheStackAcceptsIt(t *testing.T) {
	link, handler := gatedStack(t)

	link.InjectInbound(header.IPv6ProtocolNumber, syn(t, "fd00::2", "2001:db8::1"))

	reply := header.IPv6(answerTo(t, link))
	segment := header.TCP(reply.Payload())
	protocol, parsed := reply.TryParseTransportProtocol()
	if !parsed || protocol != header.TCPProtocolNumber || !segment.Flags().Contains(header.TCPFlagRst) {
		t.Fatalf("answer = protocol %d flags %s, want a reset", protocol, segment.Flags())
	}
	if got := reply.SourceAddress().String(); got != "2001:db8::1" {
		t.Errorf("the reset comes from %s, want the destination asked for", got)
	}
	if got := handler.accepted.Load(); got != 0 {
		t.Errorf("the core was handed %d connections, want none", got)
	}
}

func TestTheGateLetsIPv4ReachTheStack(t *testing.T) {
	link, _ := gatedStack(t)

	link.InjectInbound(header.IPv4ProtocolNumber, syn(t, "10.33.0.2", "192.0.2.1"))

	segment := header.TCP(header.IPv4(answerTo(t, link)).Payload())
	if want := header.TCPFlagSyn | header.TCPFlagAck; segment.Flags() != want {
		t.Fatalf("answer flags = %s, want %s from the stack", segment.Flags(), want)
	}
}

type countingHandler struct{ accepted atomic.Int32 }

func (h *countingHandler) HandleTCP(connection adapter.TCPConn) {
	h.accepted.Add(1)
	_ = connection.Close()
}

func (h *countingHandler) HandleUDP(connection adapter.UDPConn) { _ = connection.Close() }

func gatedStack(t *testing.T) (*channel.Endpoint, *countingHandler) {
	t.Helper()
	link := channel.New(16, 1500, "")
	refused, err := newRefuser(link, 1500)
	if err != nil {
		t.Fatalf("the refuser: %v", err)
	}
	handler := &countingHandler{}
	main, err := core.CreateStack(&core.Config{
		LinkEndpoint:     &familyGate{LinkEndpoint: link, refuser: refused},
		TransportHandler: handler,
	})
	if err != nil {
		t.Fatalf("the stack: %v", err)
	}
	t.Cleanup(func() {
		main.Close()
		main.Wait()
		refused.Close()
		link.Close()
	})
	return link, handler
}

func syn(t *testing.T, source, destination string) *stack.PacketBuffer {
	t.Helper()
	from := tcpip.AddrFromSlice(netip.MustParseAddr(source).AsSlice())
	to := tcpip.AddrFromSlice(netip.MustParseAddr(destination).AsSlice())

	segment := header.TCP(make([]byte, header.TCPMinimumSize))
	segment.Encode(&header.TCPFields{
		SrcPort:    40000,
		DstPort:    443,
		SeqNum:     1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	segment.SetChecksum(^segment.CalculateChecksum(
		header.PseudoHeaderChecksum(header.TCPProtocolNumber, from, to, header.TCPMinimumSize),
	))

	var packet []byte
	if from.Len() == header.IPv6AddressSize {
		ip := header.IPv6(make([]byte, header.IPv6MinimumSize))
		ip.Encode(&header.IPv6Fields{
			PayloadLength:     header.TCPMinimumSize,
			TransportProtocol: header.TCPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           from,
			DstAddr:           to,
		})
		packet = append(ip, segment...)
	} else {
		ip := header.IPv4(make([]byte, header.IPv4MinimumSize))
		ip.Encode(&header.IPv4Fields{
			TotalLength: header.IPv4MinimumSize + header.TCPMinimumSize,
			TTL:         64,
			Protocol:    uint8(header.TCPProtocolNumber),
			SrcAddr:     from,
			DstAddr:     to,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		packet = append(ip, segment...)
	}
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
}

func answerTo(t *testing.T, link *channel.Endpoint) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	packet := link.ReadContext(ctx)
	if packet == nil {
		t.Fatal("nothing answered")
	}
	defer packet.DecRef()
	return packet.ToView().AsSlice()
}
