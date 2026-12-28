package tunnel

import (
	"errors"
	"testing"

	"verqis-service/internal/route"
)

func TestAnEngineRaisesTheEntryAgainOnlyWhereItsSizeFollowsTheSession(t *testing.T) {
	moves := append(entryMoves(t), entryMove{"another size", readEntry(t, awgClientJSON()),
		readEntry(t, awgClientJSON(`"mtu": "1376"`, `"mtu": "1280"`)), "1420", true, true})
	checkEntryMoves(t, moves, func(t *testing.T, running *Entry) carrier {
		raised, _ := sizesOf(wgQuick(t, "10.8.1.2/32", plain, "1420", everywhere), running, 0)
		return &engineCarrier{entry: running, hopBind: newSwitchBind(nil), sizes: raised}
	})
}

func TestTheEngineInThisProcessLeavesTheFiltersToTheKillSwitch(t *testing.T) {
	config, err := FromClientJSON([]byte(awgClientJSON()))
	if err != nil {
		t.Fatal(err)
	}
	if restrictsTraffic(config) {
		t.Error("a default route reads as filters nothing here installs")
	}
}

func TestAFirstHopSizedByTheSessionIsRestartedForAnotherUplink(t *testing.T) {
	read := func(sized bool) *Entry {
		entry, err := EntryFrom(withEntry(awgClientJSON()))
		if err != nil {
			t.Fatal(err)
		}
		if !sized {
			entry.wireGuard.Interface.MTU = 0
		}
		return entry
	}
	unsized := unsizedSession(t, "10.9.0.5/32", "203.0.113.7", 0)
	for _, test := range []struct {
		name    string
		config  *wgConfig
		entry   *Entry
		running int
		unread  error
		restart bool
	}{
		{"a hop sized by the session", unsized, read(false), 1500, nil, true},
		{"an uplink of the same size", unsized, read(false), 1400, nil, false},
		{"a size the config names", wgQuick(t, "10.9.0.5/32", plain, "1420", everywhere), read(false), 1500, nil, false},
		{"an uplink that would not read", unsized, read(false), 1400, errors.New("no default route"), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			underUplink(t, test.running, nil)
			raised, _ := sizesOf(test.config, test.entry, 0)
			underUplink(t, 1400, test.unread)
			carrier := &engineCarrier{
				config: test.config, entry: test.entry, adapter: &route.Adapter{}, sizes: raised,
			}
			restart, err := carrier.followUplink()
			if (test.unread != nil) != errors.Is(err, errUplinkUnread) {
				t.Fatal(err)
			}
			if restart != test.restart {
				t.Errorf("restart %v, want %v", restart, test.restart)
			}
			if carrier.sizes != raised {
				t.Errorf("the session moved to %+v without a restart", carrier.sizes)
			}
		})
	}
}

func TestTheEngineKeepsItsSizeWhereAnotherDoesNotGoIn(t *testing.T) {
	underUplink(t, 1400, nil)
	hop := readEntry(t, awgClientJSON())
	hop.wireGuard.Interface.MTU = 0
	for _, test := range []struct {
		name  string
		entry *Entry
		fails bool
	}{
		{"an adapter that is gone", nil, true},
		{"a hop sized by the session", hop, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := unsizedSession(t, "10.9.0.5/32", "203.0.113.7", 0)
			raised, _ := sizesOf(config, test.entry, 0)
			carrier := &engineCarrier{config: config, entry: test.entry, adapter: &route.Adapter{}, sizes: raised}

			taken, err := carrier.resize(1200)

			if taken || (err != nil) != test.fails {
				t.Errorf("resize = %v, %v", taken, err)
			}
			if carrier.config != config || carrier.sizes != raised {
				t.Errorf("the session is written down at %+v, it runs %+v", carrier.sizes, raised)
			}
		})
	}
}

func TestAConfigWithoutAnMTULineIsLeftToTheUplink(t *testing.T) {
	for name, test := range map[string]struct {
		line string
		want uint16
	}{
		"no line":    {"", 0},
		"1420 named": {"MTU = 1420", 1420},
	} {
		t.Run(name, func(t *testing.T) {
			config, err := parseWgQuick(`[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.8.1.2/32
`+test.line+`
[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.7:51820
`, "verqis")
			if err != nil {
				t.Fatal(err)
			}
			if config.Interface.MTU != test.want {
				t.Errorf("MTU = %d, want %d", config.Interface.MTU, test.want)
			}
		})
	}
}
