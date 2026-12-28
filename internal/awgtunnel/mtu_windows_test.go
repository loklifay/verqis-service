package awgtunnel

import (
	"errors"
	"slices"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"
)

var (
	v4 = winipcfg.AddressFamily(windows.AF_INET)
	v6 = winipcfg.AddressFamily(windows.AF_INET6)
)

func peersAt(hosts ...string) []conf.Peer {
	peers := make([]conf.Peer, 0, len(hosts))
	for _, host := range hosts {
		peers = append(peers, conf.Peer{Endpoint: conf.Endpoint{Host: host, Port: 51820}})
	}
	return peers
}

func reachedOver(peers []conf.Peer) outside { return outsideOf(&conf.Config{Peers: peers}) }

func TestBothFamiliesAreSizedByTheUplinkThePeersAreReachedOver(t *testing.T) {
	uplinks := map[winipcfg.AddressFamily]uint32{v4: 1500, v6: 1400}

	if got := reachedOver(peersAt("198.51.100.7")).sharedMTU(uplinks); got != 1420 {
		t.Errorf("an IPv4 endpoint sized the tunnel %d, want 1420 from the IPv4 uplink", got)
	}
	if got := reachedOver(peersAt("2001:db8::7")).sharedMTU(uplinks); got != 1320 {
		t.Errorf("an IPv6 endpoint sized the tunnel %d, want 1320 from the IPv6 uplink", got)
	}
}

func TestTheSizeDoesNotDependOnWhichFamilyReportedLast(t *testing.T) {
	tunnel := reachedOver(peersAt("198.51.100.7"))
	first := map[winipcfg.AddressFamily]uint32{v4: 1500}
	first[v6] = 1400
	second := map[winipcfg.AddressFamily]uint32{v6: 1400}
	second[v4] = 1500

	if a, b := tunnel.sharedMTU(first), tunnel.sharedMTU(second); a != b {
		t.Errorf("sized %d and %d by the order of the reports", a, b)
	}
}

func TestPeersInBothFamiliesTakeTheSmallerUplink(t *testing.T) {
	uplinks := map[winipcfg.AddressFamily]uint32{v4: 1500, v6: 1400}

	if got := reachedOver(peersAt("198.51.100.7", "2001:db8::7")).sharedMTU(uplinks); got != 1320 {
		t.Errorf("sized %d, want 1320 from the smaller uplink", got)
	}
}

func TestAnUnheardEndpointFamilyFallsBackToTheUplinksHeard(t *testing.T) {
	uplinks := map[winipcfg.AddressFamily]uint32{v4: 1500}

	if got := reachedOver(peersAt("2001:db8::7")).sharedMTU(uplinks); got != 1420 {
		t.Errorf("sized %d with the IPv6 uplink unheard, want 1420 from the one heard", got)
	}
	if got := reachedOver(peersAt("vpn.example")).sharedMTU(uplinks); got != 1420 {
		t.Errorf("sized %d for a peer known by name, want 1420", got)
	}
	if got := (outside{}).sharedMTU(nil); got != 0 {
		t.Errorf("sized %d with nothing heard, want nothing", got)
	}
}

func TestAnIPv6AddressInTheTunnelRaisesTheFloor(t *testing.T) {
	uplinks := map[winipcfg.AddressFamily]uint32{v4: 1300}
	tunnel := &conf.Config{Peers: peersAt("198.51.100.7")}
	tunnel.Interface.Addresses = []conf.IPCidr{{IP: []byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}, Cidr: 128}}

	if got := outsideOf(tunnel).sharedMTU(uplinks); got != 1280 {
		t.Errorf("sized %d under an IPv6 address, want the 1280 floor", got)
	}
}

// laidSizer is a sizer over an adapter that refuses the first [refusals] lays
// with [refusal] and remembers what each family was given.
func laidSizer(refusal error, refusals int) (*sizer, map[winipcfg.AddressFamily]uint32, *int) {
	laid := map[winipcfg.AddressFamily]uint32{}
	forced := 0
	sizes := &sizer{
		lay: func(family winipcfg.AddressFamily, size uint32) error {
			if family == v6 && refusals > 0 {
				refusals--
				return refusal
			}
			laid[family] = size
			return nil
		},
		force:   func(size int) { forced = size },
		uplinks: map[winipcfg.AddressFamily]uint32{},
	}
	sizes.followLocked(&conf.Config{Peers: peersAt("198.51.100.7")})
	return sizes, laid, &forced
}

func TestAFamilyThatCouldNotBeReadIsSizedOnTheNextPass(t *testing.T) {
	sizes, laid, forced := laidSizer(errors.New("the interface table is being rebuilt"), 1)

	if err := sizes.uplink(v4, 1400); err == nil {
		t.Fatal("a size one family did not take was taken as applied")
	}
	if err := sizes.uplink(v4, 1400); err != nil {
		t.Fatal(err)
	}

	if laid[v4] != 1340 || laid[v6] != 1340 || *forced != 1340 {
		t.Errorf("laid %v and forced %d, want 1340 on both families and the adapter", laid, *forced)
	}
}

func TestASizeLaidInPartIsLaidAgainWhenTheUplinkGoesBack(t *testing.T) {
	sizes, laid, forced := laidSizer(nil, 0)
	lay, refusing := sizes.lay, false
	sizes.lay = func(family winipcfg.AddressFamily, size uint32) error {
		if family == v6 && refusing {
			return errors.New("the interface table is being rebuilt")
		}
		return lay(family, size)
	}
	rows := rowsOf(nil, 0, new(bool))
	carried := uint32(1500)
	rows.link = func(winipcfg.LUID) (*winipcfg.MibIfRow2, error) {
		return &winipcfg.MibIfRow2{MTU: carried}, nil
	}
	if err := sizeByUplink(rows, v4, 7, sizes); err != nil {
		t.Fatal(err)
	}

	carried, refusing = 1400, true
	if err := sizeByUplink(rows, v4, 7, sizes); err == nil {
		t.Fatal("a size one family did not take was taken as applied")
	}
	carried, refusing = 1500, false
	if err := sizeByUplink(rows, v4, 7, sizes); err != nil {
		t.Fatal(err)
	}

	if laid[v4] != 1420 || laid[v6] != 1420 || *forced != 1420 {
		t.Errorf("laid %v and forced %d, want 1420 on both families and the adapter", laid, *forced)
	}
}

func TestAFamilyTheAdapterDoesNotCarryIsLeftForLater(t *testing.T) {
	sizes, laid, forced := laidSizer(windows.ERROR_NOT_FOUND, 1)

	if err := sizes.uplink(v4, 1400); err != nil {
		t.Fatal(err)
	}

	if laid[v4] != 1340 || *forced != 1340 {
		t.Errorf("laid %v and forced %d, want 1340", laid, *forced)
	}
	if _, ok := laid[v6]; ok {
		t.Errorf("a family not there was laid %d", laid[v6])
	}
}

func TestTheJunkOfTheConfigIsLeftRoomFor(t *testing.T) {
	uplinks := map[winipcfg.AddressFamily]uint32{v6: 1500}
	tunnel := &conf.Config{Peers: peersAt("2001:db8::7")}
	tunnel.Interface.TransportPacketJunkSize = 12

	if got := outsideOf(tunnel).sharedMTU(uplinks); got != 1408 {
		t.Errorf("sized %d with S4 of 12 towards an IPv6 server, want 1408", got)
	}
}

func TestAnUplinkThatWentAwayNoLongerSizesTheTunnel(t *testing.T) {
	sizes, laid, _ := laidSizer(nil, 0)
	if err := sizes.follow(&conf.Config{Peers: peersAt("198.51.100.7", "2001:db8::7")}); err != nil {
		t.Fatal(err)
	}
	carried := map[winipcfg.LUID]uint32{7: 1500, 9: 1400}
	var unreadable error
	rows := rowsOf(nil, 0, new(bool))
	rows.link = func(luid winipcfg.LUID) (*winipcfg.MibIfRow2, error) {
		return &winipcfg.MibIfRow2{MTU: carried[luid]}, unreadable
	}
	if err := sizeByUplink(rows, v4, 7, sizes); err != nil {
		t.Fatal(err)
	}

	var seen []uint32
	for _, luid := range []winipcfg.LUID{9, 0, 9} {
		if err := sizeByUplink(rows, v6, luid, sizes); err != nil {
			t.Fatal(err)
		}
		seen = append(seen, laid[v4])
	}
	if want := []uint32{1320, 1420, 1320}; !slices.Equal(seen, want) {
		t.Errorf("sized %v as the IPv6 uplink was there, gone and back, want %v", seen, want)
	}

	unreadable = errors.New("the interface table is being rebuilt")
	if err := sizeByUplink(rows, v6, 9, sizes); err == nil {
		t.Error("an uplink that could not be read was taken as done")
	}
	if laid[v4] != 1320 {
		t.Errorf("sized %d by an uplink that could not be read, want the size to stay", laid[v4])
	}
}
