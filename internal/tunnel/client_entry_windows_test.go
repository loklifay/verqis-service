package tunnel

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestAFirstHopReachesTheTunnelServiceSealed(t *testing.T) {
	entry, err := EntryFrom(withEntry(awgClientJSON()))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := entry.seal(hopSizes{1376})
	if err != nil {
		t.Fatalf("the entry could not be sealed: %v", err)
	}
	var read sealedEntry
	if err := json.Unmarshal(sealed, &read); err != nil {
		t.Fatal(err)
	}
	if read.Server != netip.MustParseAddr("203.0.113.10") || read.MTU != 1376 {
		t.Errorf("server %v, MTU %d", read.Server, read.MTU)
	}

	config := filepath.Join(t.TempDir(), "Verqis.conf.dpapi")
	path := entryPathOf(config)
	if err := newConfigStore(path).Save(sealed); err != nil {
		t.Fatal(err)
	}
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(onDisk, []byte("203.0.113.10")) {
		t.Error("the first hop's server is on the disk in the clear")
	}
	if carrier, err := EntryCarrier(config, true); err != nil || carrier == nil {
		t.Errorf("the tunnel service could not read the entry: %v", err)
	}
}

func TestEveryServerOfAChainReachesTheTunnelServiceSealed(t *testing.T) {
	entry, err := EntryFrom(withEntry(behind(awgClientJSON(), keeping(clientOn("203.0.113.30")))))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := entry.seal(hopSizes{1300, 1360})
	if err != nil {
		t.Fatal(err)
	}
	var read sealedEntry
	if err := json.Unmarshal(sealed, &read); err != nil {
		t.Fatal(err)
	}
	if read.MTU != 1300 || read.Before == nil || read.Before.MTU != 1360 {
		t.Fatalf("sealed as %s", sealed)
	}
	if read.Stay != "" || read.Before.Stay != entry.before.packedStay {
		t.Errorf("what leaves from the first server was sealed as %q", read.Before.Stay)
	}
	if server := read.server(); server != netip.MustParseAddr("203.0.113.30") {
		t.Errorf("the sockets leave for %v, want the first server", server)
	}
}

func TestATunnelServiceWithNoEntryFileRefusesToStart(t *testing.T) {
	_, err := EntryCarrier(filepath.Join(t.TempDir(), "Verqis.conf.dpapi"), true)
	if !errors.Is(err, ErrStartFailed) {
		t.Errorf("got %v", err)
	}
}

func TestATunnelServiceGoingStraightNeedsNoEntryFile(t *testing.T) {
	if carrier, err := EntryCarrier(filepath.Join(t.TempDir(), "Verqis.conf.dpapi"), false); err != nil || carrier == nil {
		t.Errorf("the tunnel service could not start straight: %v", err)
	}
}

func TestTheWayStraightIsSealedAsNoHop(t *testing.T) {
	sealed, err := (*Entry)(nil).seal(hopSizes{})
	if err != nil {
		t.Fatal(err)
	}
	var read sealedEntry
	if err := json.Unmarshal(sealed, &read); err != nil {
		t.Fatal(err)
	}
	if !read.straight() || read.server().IsValid() {
		t.Errorf("the way straight was sealed as %s", sealed)
	}
}

func TestTheEntryFileLiesBesideTheConfig(t *testing.T) {
	if got := entryPathOf(`C:\Data\Configurations\Verqis.conf.dpapi`); got != `C:\Data\Configurations\Verqis.entry.dpapi` {
		t.Errorf("entry file %s", got)
	}
}

func TestTheConfigOfASessionInsideAHopNamesItsSize(t *testing.T) {
	config := unsizedSession(t, "10.9.0.5/32", "203.0.113.7", 0)

	if sized := sizedTo(config, 1304); sized.Interface.MTU != 1304 || config.Interface.MTU != 0 {
		t.Errorf("written %d, kept %d; want 1304 written alone", sized.Interface.MTU, config.Interface.MTU)
	}
	if sized := sizedTo(config, 0); sized.Interface.MTU != 0 {
		t.Errorf("a session going straight was written %d", sized.Interface.MTU)
	}
}

func TestAChainedSessionFollowsItsUplinkOnlyByARestart(t *testing.T) {
	unsized := func() *Entry {
		entry := readEntry(t, awgClientJSON())
		entry.wireGuard.Interface.MTU = 0
		return entry
	}
	config := unsizedSession(t, "10.9.0.5/32", "203.0.113.7", 0)
	underUplink(t, 1400, nil)
	raised, _ := sizesOf(config, unsized(), 0)
	for _, test := range []struct {
		name    string
		entry   *Entry
		uplink  int
		unread  error
		restart bool
	}{
		{"another uplink", unsized(), 1300, nil, true},
		{"an uplink of the same size", unsized(), 1400, nil, false},
		{"an uplink that would not read", unsized(), 0, errors.New("no default route"), false},
		{"straight", nil, 1300, nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			underUplink(t, test.uplink, test.unread)
			carrier := &serviceCarrier{config: config, entry: test.entry, sizes: raised}
			restart, err := carrier.followUplink()
			if (test.unread != nil) != errors.Is(err, errUplinkUnread) || restart != test.restart {
				t.Errorf("restart %v, %v; want %v", restart, err, test.restart)
			}
		})
	}
}

func TestAnotherEntryIsRaisedBesideTheRunningOne(t *testing.T) {
	running, err := EntryFrom(withEntry(awgClientJSON()))
	if err != nil {
		t.Fatal(err)
	}
	other, err := EntryFrom(withEntry(awgClientJSON(`"hostName": "203.0.113.10"`, `"hostName": "203.0.113.30"`)))
	if err != nil {
		t.Fatal(err)
	}
	carrier := &serviceCarrier{entry: running}
	if takes, moves := carrier.takes(wgQuick(t, "10.9.0.5/32", plain, "1420", everywhere), other); !takes || !moves {
		t.Errorf("another entry: takes %v, moves %v", takes, moves)
	}
}
