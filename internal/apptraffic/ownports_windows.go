package apptraffic

import (
	"errors"
	"iter"
	"maps"
	"os"
	"time"

	"golang.org/x/sys/windows"

	"verqis-service/internal/logging"
	"verqis-service/internal/tcptable"
)

// portsReadEvery bounds how often loopback traffic has the port tables read.
const portsReadEvery = time.Second

// entrances are the ports of this process. A program sends through one of them
// to the network, and the service itself has no row.
type entrances struct {
	read func() (map[entrance]struct{}, error)
	now  func() time.Time

	// seen keeps a closed port for [lateFor], as its events arrive late.
	seen       map[entrance]time.Time
	readAt     time.Time
	saidFailed bool
}

type entrance struct {
	datagram bool
	port     uint16
}

func newEntrances() *entrances {
	return &entrances{read: ownPorts, now: time.Now, seen: map[entrance]time.Time{}}
}

func (e *entrances) either(datagram bool, one, other uint16) bool {
	if now := e.now(); now.Sub(e.readAt) >= portsReadEvery {
		e.refresh(now)
	}
	_, isOne := e.seen[entrance{datagram, one}]
	_, isOther := e.seen[entrance{datagram, other}]
	return isOne || isOther
}

func (e *entrances) refresh(now time.Time) {
	e.readAt = now
	// One family's table may fail and the rest still answer.
	ports, err := e.read()
	if err != nil && !e.saidFailed {
		e.saidFailed = true
		logging.Printf("app traffic: a port table of the service could not be read: %v", err)
	}
	for port := range ports {
		e.seen[port] = now
	}
	maps.DeleteFunc(e.seen, func(_ entrance, at time.Time) bool { return now.Sub(at) > lateFor })
}

// ownPorts are the TCP ports this process listens on and the ports of its UDP
// sockets, which do not say whether they listen.
func ownPorts() (map[entrance]struct{}, error) {
	own := uint32(os.Getpid())
	ports := map[entrance]struct{}{}
	var errs []error
	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		for datagram, table := range map[bool]func(uint32) (iter.Seq2[uint16, uint32], error){
			false: tcptable.Listeners, true: tcptable.Datagrams,
		} {
			held, err := table(family)
			errs = append(errs, err)
			for port, process := range held {
				if process == own {
					ports[entrance{datagram, port}] = struct{}{}
				}
			}
		}
	}
	return ports, errors.Join(errs...)
}
