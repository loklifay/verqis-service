package tunnel

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"verqis-service/internal/route"
	"verqis-service/internal/within"

	"verqis.local/wgextras"
)

// echoReply mirrors the identifier, sequence and payload, as a far end does.

func coverPlan() wgextras.CoverPlan {
	return wgextras.CoverPlan{
		Mode:      wgextras.CoverSteady,
		MinSize:   128,
		MaxSize:   1024,
		MinPeriod: 150 * time.Millisecond,
		MaxPeriod: 850 * time.Millisecond,
		QuietFor:  2 * time.Second,
	}
}

func echoReply(t *testing.T, id, sequence, payload int, six bool) []byte {
	t.Helper()
	message := icmp.Message{Type: ipv4.ICMPTypeEchoReply}
	if six {
		message.Type = ipv6.ICMPTypeEchoReply
	}
	message.Body = &icmp.Echo{ID: id, Seq: sequence, Data: make([]byte, payload)}
	encoded, err := message.Marshal(nil)
	if err != nil {
		t.Fatalf("the reply could not be built: %v", err)
	}
	return encoded
}

func TestCoverReadsAReplyWithAndWithoutItsHeader(t *testing.T) {
	message := echoReply(t, wgextras.CoverIdentifier, 7, 32, false)

	header := make([]byte, coverHeaderV4)
	header[0] = 4<<4 | coverHeaderV4/4
	header[9] = 1
	datagram := append(header, message...)

	for name, packet := range map[string][]byte{
		"the message alone":  message,
		"the whole datagram": datagram,
	} {
		parsed, err := icmp.ParseMessage(ipv4.ICMPTypeEchoReply.Protocol(), icmpBody(packet))
		if err != nil {
			t.Fatalf("%s: the reply did not parse: %v", name, err)
		}
		echo, ours := parsed.Body.(*icmp.Echo)
		if !ours || echo.ID != wgextras.CoverIdentifier || echo.Seq != 7 {
			t.Fatalf("%s: the reply came back as %+v", name, parsed.Body)
		}
	}
}

func TestCoverLeavesAMessageThatIsNotADatagramAlone(t *testing.T) {
	for name, packet := range map[string][]byte{
		"an IPv6 reply": echoReply(t, wgextras.CoverIdentifier, 1, 64, true),
		"an IPv4 reply": echoReply(t, wgextras.CoverIdentifier, 1, 64, false),
	} {
		if body := icmpBody(packet); len(body) != len(packet) {
			t.Errorf("%s: %d bytes were taken off the front of it", name, len(packet)-len(body))
		}
	}
}

func TestCoverCountsOnlyItsOwnAnswers(t *testing.T) {
	session := newCoverSession(
		coverPlan(),
		nil,
		netip.MustParseAddr("10.8.1.2"),
		[]netip.Addr{netip.MustParseAddr("10.8.1.1")},
	)

	session.take(echoReply(t, wgextras.CoverIdentifier+1, 1, 64, false))
	if session.ReceivedBytes() != 0 {
		t.Fatalf("somebody else's ping counted %d bytes of cover", session.ReceivedBytes())
	}

	session.take(echoReply(t, wgextras.CoverIdentifier, 1, 64, false))
	if want := uint64(coverHeaderV4 + coverEchoHead + 64); session.ReceivedBytes() != want {
		t.Fatalf("an answer counted %d bytes, want %d", session.ReceivedBytes(), want)
	}
}

func TestCoverAsksForTheWholePacket(t *testing.T) {
	for name, source := range map[string]netip.Addr{
		"IPv4": netip.MustParseAddr("10.8.1.2"),
		"IPv6": netip.MustParseAddr("fd00::2"),
	} {
		session := newCoverSession(coverPlan(), nil, source, nil)
		header := coverHeaderV4
		if source.Is6() {
			header = coverHeaderV6
		}
		if session.header() != header {
			t.Errorf("%s: the header is %d bytes, want %d", name, session.header(), header)
		}
	}
}

func TestCoverBuildsTheSameEchoTheLibraryWould(t *testing.T) {
	for name, echo := range map[string]icmp.Type{
		"IPv4": ipv4.ICMPTypeEcho,
		"IPv6": ipv6.ICMPTypeEchoRequest,
	} {
		for _, payload := range []int{0, 1, 56, 1441} {
			reference := icmp.Message{
				Type: echo,
				Body: &icmp.Echo{ID: wgextras.CoverIdentifier, Seq: 4242, Data: make([]byte, payload)},
			}
			want, err := reference.Marshal(nil)
			if err != nil {
				t.Fatalf("%s: the reference message could not be built: %v", name, err)
			}

			got := make([]byte, coverEchoHead+payload)
			writeEcho(got, echo, wgextras.CoverIdentifier, 4242)

			if !bytes.Equal(got, want) {
				t.Errorf("%s with %d bytes of payload: built %#x, want %#x", name, payload, got, want)
			}
		}
	}
}

func TestCoverLeavesNothingOfTheLastPacketBehind(t *testing.T) {
	buffer := make([]byte, 64)
	for index := range buffer {
		buffer[index] = 0xaa
	}

	writeEcho(buffer[:16], ipv4.ICMPTypeEcho, wgextras.CoverIdentifier, 1)

	for index, value := range buffer[coverEchoHead:16] {
		if value != 0 {
			t.Fatalf("byte %d of the payload is %#x, want zero", index, value)
		}
	}
}

func coveringController(generation int) (*Controller, netip.Addr) {
	source := netip.MustParseAddr("10.8.1.2")
	return &Controller{
		generation: generation,
		coverProfile: TrafficCover{
			Plan:    coverPlan(),
			Source:  []netip.Addr{source},
			Targets: []netip.Addr{netip.MustParseAddr("10.8.1.1")},
		},
	}, source
}

func TestCoverSwitchedOffDuringTheWaitDoesNotStart(t *testing.T) {
	controller, source := coveringController(1)

	controller.setCoverPlan(TrafficCover{})

	if session := controller.publishCover(1, nil, source, 1420); session != nil {
		t.Fatal("cover switched off while the address was awaited started anyway")
	}
}

func TestCoverOfAnEarlierSessionLeavesTheLaterOnesGenerator(t *testing.T) {
	controller, source := coveringController(2)
	later := newCoverSession(coverPlan(), nil, source, controller.coverProfile.Targets)
	controller.cover.Store(later)
	t.Cleanup(later.Close)

	if session := controller.publishCover(1, nil, source, 1420); session != nil {
		t.Fatal("an earlier session's start published a generator")
	}
	if controller.cover.Load() != later {
		t.Fatal("an earlier session's start took the later session's generator")
	}
}

type coverPort struct{ asked chan struct{} }

func (p *coverPort) WaitForAddress(netip.Addr, time.Duration) error {
	p.asked <- struct{}{}
	return nil
}
func (p *coverPort) MTU(bool) (int, error)             { return 1420, nil }
func (p *coverPort) Counters() (route.Counters, error) { return route.Counters{}, nil }

const coveredConfig = `{"protocol":"awg","hostName":"a.example","dns1":"10.8.1.1","awg_config_data":{"client_ip":"10.8.1.2/32"}}`

func TestCoverTurnedOnUnderALiveSessionStartsOnce(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.config = []byte(coveredConfig)
	manager.active = manager.wireGuard
	controller := manager.wireGuard
	controller.state = StateConnected
	port := &coverPort{asked: make(chan struct{}, 4)}
	controller.startCover(controller.generation, port)
	t.Cleanup(controller.stopCover)
	covering := func() bool { return controller.cover.Load() != nil }

	for _, round := range []string{"turned on", "turned on again"} {
		manager.SetTrafficCover(TrafficCover{Plan: coverPlan()})
		within.Receive(t, port.asked, round+": the start")
		waitFor(t, round+": the generator", covering)
		session := controller.cover.Load()
		if want := netip.MustParseAddr("10.8.1.2"); session.source != want {
			t.Errorf("%s: it sends from %v, want the config's %v", round, session.source, want)
		}

		controller.takeExtras(manager.config)
		controller.startCover(controller.generation, port)
		within.Receive(t, port.asked, round+": the start that came second")
		if controller.cover.Load() != session || len(port.asked) != 0 {
			t.Errorf("%s: the generator was started again", round)
		}

		manager.SetTrafficCover(TrafficCover{})
		if covering() {
			t.Errorf("%s: it outlived being turned off", round)
		}
	}
}

func TestCoverStatedBeforeTheAdapterStandsWaitsForIt(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.config = []byte(coveredConfig)
	manager.active = manager.wireGuard
	controller := manager.wireGuard
	t.Cleanup(controller.stopCover)

	manager.SetTrafficCover(TrafficCover{Plan: coverPlan()})
	if controller.cover.Load() != nil {
		t.Fatal("cover started with no adapter to leave by")
	}

	controller.startCover(controller.generation, &coverPort{asked: make(chan struct{}, 4)})
	if controller.cover.Load() == nil {
		t.Error("the profile stated during the raise was lost")
	}
}

func TestCoverAimsOnlyWhereItsProfileDoes(t *testing.T) {
	controller, source := coveringController(1)
	session := newCoverSession(coverPlan(), nil, source, controller.coverProfile.Targets)

	if !session.aims(controller.coverProfile) {
		t.Error("the profile the session was raised for aims elsewhere")
	}
	moved := controller.coverProfile
	moved.Targets = []netip.Addr{netip.MustParseAddr("10.8.0.1")}
	if session.aims(moved) {
		t.Error("other targets read as the same search")
	}
}
