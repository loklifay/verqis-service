package zapret

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"verqis-service/internal/route"
)

var (
	wifi = route.Physical{
		V4:        route.Gateway{LUID: 7, Index: 12, NextHop: netip.MustParseAddr("192.168.0.1")},
		Resolvers: []netip.Addr{netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("8.8.8.8")},
	}
	cdnNode = []netip.Addr{netip.MustParseAddr("203.0.113.7")}
)

func refusingSystem(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("the system's resolver was asked")
}

// The handshakes leave by the network's interface, so its own resolvers name
// the node they go to. One that does not answer passes the question on.
func TestAProbeNameIsAskedOfTheNetworksResolversFromItsInterface(t *testing.T) {
	var asked []netip.AddrPort
	var bound []uint32
	addresses, err := resolveOn(context.Background(), wifi, "example.com",
		func(_ context.Context, resolver netip.AddrPort, bind uint32, _ string) ([]netip.Addr, error) {
			asked = append(asked, resolver)
			bound = append(bound, bind)
			if resolver.Addr() == wifi.Resolvers[0] {
				return nil, errors.New("silent")
			}
			return cdnNode, nil
		}, refusingSystem)

	if err != nil || !slices.Equal(addresses, cdnNode) {
		t.Fatalf("answered %v, %v; want the second resolver's node", addresses, err)
	}
	if len(asked) != 2 || asked[1] != netip.MustParseAddrPort("8.8.8.8:53") {
		t.Errorf("asked %v, want both resolvers in order on port 53", asked)
	}
	if !slices.Equal(bound, []uint32{12, 12}) {
		t.Errorf("bound to %v, want the network's interface", bound)
	}
}

// The second resolver answers only while its question still has time.
func TestASilentResolverLeavesTimeForTheNext(t *testing.T) {
	for name, budget := range map[string]time.Duration{
		"the whole allowance": resolveAllowance,
		"a short remainder":   time.Second,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), budget)
				defer cancel()
				started := time.Now()

				addresses, err := resolveOn(ctx, wifi, "example.com",
					func(ctx context.Context, resolver netip.AddrPort, _ uint32, _ string) ([]netip.Addr, error) {
						if resolver.Addr() == wifi.Resolvers[0] {
							<-ctx.Done()
						}
						return cdnNode, ctx.Err()
					}, refusingSystem)

				if err != nil || !slices.Equal(addresses, cdnNode) {
					t.Errorf("answered %v, %v, want the second resolver's node", addresses, err)
				}
				if elapsed := time.Since(started); elapsed > min(resolverTimeout, budget/2) {
					t.Errorf("the silent resolver took %s of %s", elapsed, budget)
				}
			})
		})
	}
}

func TestANetworkWithoutResolversLeavesTheNameToTheSystem(t *testing.T) {
	addresses, err := resolveOn(context.Background(), route.Physical{V4: wifi.V4}, "example.com",
		func(context.Context, netip.AddrPort, uint32, string) ([]netip.Addr, error) {
			t.Error("a resolver was asked where the network names none")
			return nil, nil
		},
		func(context.Context, string, string) ([]netip.Addr, error) { return cdnNode, nil })

	if err != nil || !slices.Equal(addresses, cdnNode) {
		t.Errorf("answered %v, %v; want the system's answer", addresses, err)
	}
}

func TestResolversThatGiveNoAddressAreAFailure(t *testing.T) {
	_, err := resolveOn(context.Background(), wifi, "example.com",
		func(context.Context, netip.AddrPort, uint32, string) ([]netip.Addr, error) { return nil, nil },
		refusingSystem)

	if !errors.Is(err, errNoAddress) {
		t.Errorf("error %v, want %v", err, errNoAddress)
	}
}

// answered is the reply to [question] with [address], cut short with none.
func answered(question []byte, address netip.Addr) []byte {
	var message dnsmessage.Message
	if message.Unpack(question) != nil || len(message.Questions) != 1 {
		return nil
	}
	message.Response = true
	message.Truncated = !address.IsValid()
	message.Additionals = nil
	asked := message.Questions[0]
	if address.IsValid() && asked.Type == dnsmessage.TypeA {
		message.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: asked.Name, Type: asked.Type, Class: asked.Class, TTL: 60},
			Body:   &dnsmessage.AResource{A: address.As4()},
		}}
	}
	packed, err := message.Pack()
	if err != nil {
		return nil
	}
	return packed
}

func TestAnAnswerCutShortIsReadWholeOverTCP(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	resolver := netip.MustParseAddrPort(listener.Addr().String())
	datagrams, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(resolver))
	if err != nil {
		t.Skipf("the port is taken over UDP: %v", err)
	}
	defer datagrams.Close()
	go func() {
		buffer := make([]byte, 1500)
		for {
			size, from, err := datagrams.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			_, _ = datagrams.WriteToUDPAddrPort(answered(buffer[:size], netip.Addr{}), from)
		}
	}()
	go func() {
		stream, err := listener.Accept()
		if err != nil {
			return
		}
		defer stream.Close()
		for {
			var length [2]byte
			if _, err := io.ReadFull(stream, length[:]); err != nil {
				return
			}
			question := make([]byte, binary.BigEndian.Uint16(length[:]))
			if _, err := io.ReadFull(stream, question); err != nil {
				return
			}
			reply := answered(question, cdnNode[0])
			_, _ = stream.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	addresses, err := askBound(ctx, resolver, 0, "example.com")

	if err != nil || !slices.Equal(addresses, cdnNode) {
		t.Errorf("answered %v, %v; want the addresses the whole answer holds", addresses, err)
	}
}
