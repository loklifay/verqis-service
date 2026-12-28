package tunnel

import (
	"testing"

	"verqis-service/internal/proxy"
	"verqis-service/internal/route"
)

// A stopped engine must answer as silent rather than panic under the reporting
// loop.
func TestAnEngineReadAfterItStoppedAnswersAsASilentOne(t *testing.T) {
	config, err := FromClientJSON([]byte(awgClientJSON()))
	if err != nil {
		t.Fatalf("the config would not parse: %v", err)
	}
	engine, err := startProxyEngine(config, nil)
	if err != nil {
		t.Fatalf("the engine would not start: %v", err)
	}

	engine.Close()
	engine.Close()

	if when := engine.LastHandshake(); !when.IsZero() {
		t.Errorf("a stopped engine answered %v", when)
	}
}

func TestARunningEngineWithoutAHandshakeHeardNothing(t *testing.T) {
	config, err := FromClientJSON([]byte(awgClientJSON()))
	if err != nil {
		t.Fatalf("the config would not parse: %v", err)
	}
	engine, err := startProxyEngine(config, nil)
	if err != nil {
		t.Fatalf("the engine would not start: %v", err)
	}
	defer engine.Close()

	// The first handshake may have left by now, so what was sent is not asked.
	if got := engine.Statistics(); got.ReceivedBytes != 0 || !got.LastHandshake.IsZero() {
		t.Errorf("a fresh engine read %+v, want nothing heard", got)
	}
	if when := engine.LastHandshake(); !when.IsZero() {
		t.Errorf("a peer that never answered has a handshake at %v", when)
	}
}

func TestAProxySessionIsSizedByItsUplink(t *testing.T) {
	underUplink(t, 1300, nil)
	config := unsizedSession(t, "10.9.0.5/32", "203.0.113.7", 12)
	for name, test := range map[string]struct {
		entry *Entry
		want  sizes
	}{
		"straight":            {nil, sizes{session: 1228}},
		"through a first hop": {&Entry{wireGuard: unsizedSession(t, "10.8.1.2/32", "203.0.113.10", 0)}, sizes{session: 1168, hops: hopSizes{1240}}},
	} {
		t.Run(name, func(t *testing.T) {
			engine, err := startProxyEngine(config, test.entry)
			if err != nil {
				t.Fatalf("the engine would not start: %v", err)
			}
			defer engine.Close()

			if engine.sizes != test.want {
				t.Errorf("raised at %+v, want %+v", engine.sizes, test.want)
			}
		})
	}
}

func TestAStreamsFirstHopIsSizedByTheWayItLeavesBy(t *testing.T) {
	underUplink(t, 1300, nil)
	hop := unsizedSession(t, "10.8.1.2/32", "203.0.113.10", 12)
	if got := streamSizes(&Entry{wireGuard: hop}, uplinkOf(route.Physical{}))[0]; got != 1228 {
		t.Errorf("sized %d, want 1228", got)
	}
	hop.Interface.MTU = 1376
	if got := streamSizes(&Entry{wireGuard: hop}, uplinkOf(route.Physical{}))[0]; got != 1376 {
		t.Errorf("sized %d, want the 1376 it names", got)
	}
}

func TestASessionNamingNoEntryGoesStraightToItsServer(t *testing.T) {
	entry, err := EntryFrom([]byte(`{"protocol":"awg"}`))
	if err != nil || entry != nil {
		t.Fatalf("got %v, %v", entry, err)
	}
}

func TestAnEntryThatCannotBeReadRefusesTheSession(t *testing.T) {
	if _, err := EntryFrom([]byte(`{"clientEntry":{"protocol":"awg"}}`)); err == nil {
		t.Fatal("an entry with no data was taken")
	}
}

// A flow the rules sent past the server is answered by its own host. Counted
// as the server's answer, it would pass a silent server as live.
func TestTheFarEndIsJudgedByTheEngineAndNotByWhatThePortCarried(t *testing.T) {
	config, err := FromClientJSON([]byte(awgClientJSON()))
	if err != nil {
		t.Fatalf("the config would not parse: %v", err)
	}
	engine, err := startProxyEngine(config, nil)
	if err != nil {
		t.Fatalf("the engine would not start: %v", err)
	}
	t.Cleanup(engine.Close)
	server := &proxy.Server{}
	server.CountSent(64)
	server.CountReceived(512)

	statistics, busy := proxyStatistics(nil, engine, server)

	if statistics.ReceivedBytes != 0 || !statistics.LastHandshake.IsZero() {
		t.Errorf("a server that never answered reads as %+v", statistics)
	}
	if busy.SentBytes != 64 || busy.ReceivedBytes != 512 {
		t.Errorf("the port carried %+v, want 64 sent and 512 received", busy)
	}
}
