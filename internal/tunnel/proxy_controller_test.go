package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"verqis.local/netkit/proxyport/porttest"
	"verqis.local/netkit/socks5"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/parktest"
	"verqis-service/internal/proxy"
	"verqis-service/internal/route"
	"verqis-service/internal/within"
)

func TestAPortSomethingElseHoldsIsRefusedByName(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("could not hold a port: %v", err)
	}
	t.Cleanup(func() { _ = held.Close() })
	port := held.Addr().(*net.TCPAddr).Port

	failures := make(chan error, 1)
	controller := newProxyController()
	controller.OnError = func(reason error) { failures <- reason }
	raw := proxyJSON(fmt.Sprintf(
		`{"mode": "loopback", "port": %d, "user": "someone", "password": "secret"}`, port,
	))
	if err := controller.Start(context.Background(), []byte(raw)); err != nil {
		t.Fatalf("start = %v, want the refusal to arrive as a failure", err)
	}

	select {
	case reason := <-failures:
		if !errors.Is(reason, ErrPortUnavailable) {
			t.Errorf("failure = %v, want the port named", reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the session never failed")
	}
}

func TestAWireGuardPortNamesTheServerItsDatagramsLeaveFor(t *testing.T) {
	entry := strings.ReplaceAll(awgClientJSON(), "203.0.113.10", "198.51.100.20")
	entry = strings.Replace(entry, `"protocol": "awg",`, `"protocol": "awg", "door": `+doorJSON+`,`, 1)
	for _, session := range []struct {
		name  string
		raw   func(block string) string
		first netip.Addr
	}{
		{"straight", proxyJSON, netip.MustParseAddr("203.0.113.10")},
		{"through an entry", func(block string) string {
			return strings.Replace(proxyJSON(block), `"protocol": "awg",`, `"protocol": "awg", "clientEntry": `+entry+`,`, 1)
		}, netip.MustParseAddr("198.51.100.20")},
	} {
		t.Run(session.name, func(t *testing.T) {
			free, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("could not find a port: %v", err)
			}
			port := free.Addr().(*net.TCPAddr).Port
			_ = free.Close()
			controller := newProxyController()
			t.Cleanup(controller.Stop)
			raw := session.raw(fmt.Sprintf(`{"mode": "loopback", "port": %d, "user": "someone", "password": "secret"}`, port))

			if err := controller.Start(context.Background(), []byte(raw)); err != nil {
				t.Fatalf("start = %v", err)
			}

			deadline := time.Now().Add(5 * time.Second)
			for !controller.serverEndpoint().IsValid() && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if got := controller.serverEndpoint(); got != session.first {
				t.Errorf("the port names %v, want %v", got, session.first)
			}
		})
	}
}

// A port opened on a network that would not read keeps the connected-only
// local networks in the tunnel and reads the network again.
func TestAPortOpenedOnANetworkThatWouldNotReadReadsItAgain(t *testing.T) {
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("could not find a port: %v", err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	_ = free.Close()
	raw := strings.Replace(
		withSites("2", "169.254.0.0/16"),
		`"config_version": 0,`,
		fmt.Sprintf(`"config_version": 0, "bypassLocalNetwork": true, "connectedLocalNetworks": ["192.168.0.0/16"],
		 "proxy": {"mode": "loopback", "port": %d, "user": "someone", "password": "secret"},`, port),
		1,
	)
	home := route.Physical{Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7}}}
	controller := newProxyController()
	t.Cleanup(controller.Stop)
	var reads atomic.Int32
	controller.readPhysical = func(uint64) (route.Physical, error) {
		if reads.Add(1) == 1 {
			return route.Physical{}, errors.New("the table would not read")
		}
		return home, nil
	}
	retries := make(chan func(), 1)
	controller.owedNetworkRead.Schedule = func(_ time.Duration, again func()) { retries <- again }

	if err := controller.Start(context.Background(), []byte(raw)); err != nil {
		t.Fatalf("start = %v", err)
	}
	var again func()
	select {
	case again = <-retries:
	case <-time.After(5 * time.Second):
		t.Fatal("the read that failed was never owed")
	}
	host := netip.MustParseAddr("192.168.1.5")
	if direction := controller.server.CurrentPolicy().ForAddress(host); direction != dnsroute.DirectionTunnel {
		t.Fatalf("before the network read the host went %q, want the tunnel", direction)
	}

	again()

	if direction := controller.server.CurrentPolicy().ForAddress(host); direction != dnsroute.DirectionBypass {
		t.Errorf("once the network read the host went %q, want past the tunnel", direction)
	}
	if controller.owedNetworkRead.owed() {
		t.Error("a read that succeeded is still owed")
	}
}

// passOvertaking runs [pass] twice, the second begun while the first has read the network and not
// acted on it. [reading] closes with that read, [release] lets it go.
func passOvertaking(t *testing.T, frame string, pass func(), reading, release chan struct{}) {
	t.Helper()
	earlier, later := make(chan struct{}), make(chan struct{})
	go func() { defer close(earlier); pass() }()
	within.Receive(t, reading, "the first read of the network")
	go func() { defer close(later); pass() }()
	parktest.Wait(t, frame, later)
	close(release)
	within.Receive(t, earlier, "the end of the first pass")
	within.Receive(t, later, "the end of the second pass")
}

// readsInTurn answers [networks] in the order asked, the first held until [release] closes.
func readsInTurn(reading, release chan struct{}, networks ...route.Physical) func() route.Physical {
	var asked atomic.Int32
	return func() route.Physical {
		index := asked.Add(1) - 1
		if index == 0 {
			close(reading)
			<-release
		}
		return networks[index]
	}
}

func standingOn(prefix string) route.Physical {
	return route.Physical{Connected: []route.Subnet{{Prefix: netip.MustParsePrefix(prefix), LUID: 7, Index: 7}}}
}

func TestAPortStaysOnTheNetworkReadLast(t *testing.T) {
	document := []byte(strings.Replace(
		withSites("2", "169.254.0.0/16"),
		`"config_version": 0,`,
		`"config_version": 0, "bypassLocalNetwork": true, "connectedLocalNetworks": ["192.168.0.0/16"],`,
		1,
	))
	plan := proxyPlanFrom(document, true)
	server := &proxy.Server{}
	server.SetPolicy(plan.policyOn(route.Physical{}))
	controller := newProxyController()
	controller.server, controller.policyOn, controller.table = server, plan.policyOn, plan.table
	reading, release := make(chan struct{}), make(chan struct{})
	read := readsInTurn(reading, release, standingOn("192.168.1.0/24"), standingOn("192.168.7.0/24"))
	controller.readPhysical = func(uint64) (route.Physical, error) { return read(), nil }

	passOvertaking(t, "(*proxyController).followNetwork(", controller.rebindToNetwork, reading, release)

	if direction := server.CurrentPolicy().ForAddress(netip.MustParseAddr("192.168.7.5")); direction != dnsroute.DirectionBypass {
		t.Errorf("a host of the network read last goes %q, want past the tunnel", direction)
	}
}

func TestAPortSaysHowManyHoldItOnceTheNumberMoves(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	port := sharedPort(t, manager.proxy)
	manager.proxy.state = StateConnected
	manager.active = manager.proxy
	told, looked := make(chan int, 16), make(chan struct{}, 16)
	manager.OnChange = func() { told <- manager.Snapshot().Proxy.Clients }
	manager.OnStatistics = func(Statistics) { looked <- struct{}{} }

	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		manager.proxy.report(manager.proxy.generation, stop)
	}()
	defer func() {
		close(stop)
		within.Receive(t, done, "the end of the reports")
	}()

	far := porttest.EchoServer(t)
	caller, code := porttest.Speak(t, port.Address(), "someone", "secret", socks5.Target{Address: far.Addr(), Port: far.Port()})
	if code != socks5.ReplySucceeded {
		t.Fatalf("the caller was answered %d", code)
	}
	if clients := within.Receive(t, told, "the news of a caller"); clients != 1 {
		t.Fatalf("the port says %d hold it, want 1", clients)
	}
	for len(looked) > 0 {
		<-looked
	}
	within.Receive(t, looked, "the next look")
	within.Receive(t, looked, "the look after it")
	if len(told) != 0 {
		t.Error("a number that stood still was told again")
	}

	_ = caller.Close()
	if clients := within.Receive(t, told, "the news of the caller gone"); clients != 0 {
		t.Errorf("the port says %d hold it, want none", clients)
	}
}
