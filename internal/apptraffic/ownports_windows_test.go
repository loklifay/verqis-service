package apptraffic

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestAnEntranceOutlivesItsClosingByTheDelayOfItsEvents(t *testing.T) {
	now := time.Now()
	open := map[entrance]struct{}{{port: 1080}: {}}
	ports := &entrances{
		read: func() (map[entrance]struct{}, error) { return open, nil },
		now:  func() time.Time { return now },
		seen: map[entrance]time.Time{},
	}
	if !ports.either(false, 50123, 1080) {
		t.Fatal("an open port was not taken for an entrance")
	}

	open = map[entrance]struct{}{}
	now = now.Add(lateFor)
	if !ports.either(false, 50123, 1080) {
		t.Fatal("a port was forgotten before the last of its events")
	}
	now = now.Add(lateFor + portsReadEvery)
	if ports.either(false, 50123, 1080) {
		t.Fatal("a port closed long ago is still an entrance")
	}
}

func TestThePortTablesAreReadOnceASecond(t *testing.T) {
	now := time.Now()
	reads := 0
	ports := &entrances{
		read: func() (map[entrance]struct{}, error) { reads++; return nil, nil },
		now:  func() time.Time { return now },
		seen: map[entrance]time.Time{},
	}
	for range 1000 {
		ports.either(false, 28194, 28194)
	}
	if reads != 1 {
		t.Fatalf("read %d times within one second", reads)
	}
	now = now.Add(portsReadEvery)
	ports.either(false, 28194, 28194)
	if reads != 2 {
		t.Fatalf("read %d times over two seconds", reads)
	}
}

func TestATableThatFailedLeavesTheOthersPorts(t *testing.T) {
	ports := &entrances{
		read: func() (map[entrance]struct{}, error) {
			return map[entrance]struct{}{{port: 1080}: {}}, errors.New("no IPv6 table")
		},
		now:  time.Now,
		seen: map[entrance]time.Time{},
	}
	if !ports.either(false, 1080, 50123) {
		t.Fatal("a port that was read is missing beside a table that was not")
	}
}

func entranceOf(t *testing.T, address net.Addr) entrance {
	t.Helper()
	_, datagram := address.(*net.UDPAddr)
	return entrance{datagram, portOf(t, address)}
}
