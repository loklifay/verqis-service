package xray

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"verqis-service/internal/clienttest"
)

var (
	silentAddress    = netip.MustParseAddr("198.51.100.7")
	answeringAddress = netip.MustParseAddr("198.51.100.8")
)

// fakeDial takes a connection only at [answering], anywhere else it hangs until the dial is given up on.
type fakeDial struct {
	answering netip.Addr

	mutex  sync.Mutex
	dialed []string
}

func (f *fakeDial) dial(ctx context.Context, _, address string) (net.Conn, error) {
	f.mutex.Lock()
	f.dialed = append(f.dialed, address)
	f.mutex.Unlock()
	if strings.HasPrefix(address, f.answering.String()+":") {
		near, far := net.Pipe()
		_ = far.Close()
		return near, nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (f *fakeDial) seen() []string {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return slices.Clone(f.dialed)
}

func racing(dial *fakeDial) Params {
	racing := params()
	racing.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{silentAddress, answeringAddress}, nil
	}
	racing.Dial = dial.dial
	return racing
}

func TestASilentFirstAddressGivesWayToOneThatTakesAConnection(t *testing.T) {
	dial := &fakeDial{answering: answeringAddress}

	config, err := Parse([]byte(clientJSON(document())), racing(dial))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if config.Endpoint != answeringAddress {
		t.Errorf("endpoint = %v, want %v", config.Endpoint, answeringAddress)
	}
	if !strings.Contains(string(config.Document), `"address":"198.51.100.8"`) {
		t.Errorf("the server was not rewritten to the address that answered: %s", config.Document)
	}
	if want := []string{"198.51.100.7:443", "198.51.100.8:443"}; !slices.Equal(dial.seen(), want) {
		t.Errorf("dialled %v, want %v", dial.seen(), want)
	}
}

// A resolver hands the families over grouped: a group of silent IPv6 addresses
// must not hold the IPv4 one that answers back a stagger per address.
func TestTheOtherFamilyIsProbedSecond(t *testing.T) {
	dial := &fakeDial{answering: answeringAddress}
	grouped := racing(dial)
	grouped.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"),
			netip.MustParseAddr("2001:db8::3"), netip.MustParseAddr("2001:db8::4"),
			answeringAddress,
		}, nil
	}

	config, err := Parse([]byte(clientJSON(document())), grouped)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if config.Endpoint != answeringAddress {
		t.Errorf("endpoint = %v, want %v", config.Endpoint, answeringAddress)
	}
	if want := []string{"[2001:db8::1]:443", "198.51.100.8:443"}; !slices.Equal(dial.seen(), want) {
		t.Errorf("dialled %v, want the first and then the other family", dial.seen())
	}
}

func TestWhenNoAddressTakesAConnectionTheFirstIsKept(t *testing.T) {
	refusing := racing(&fakeDial{})
	refusing.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}

	config, err := Parse([]byte(clientJSON(document())), refusing)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if config.Endpoint != silentAddress {
		t.Errorf("endpoint = %v, want the first %v", config.Endpoint, silentAddress)
	}
}

// A slow resolver may answer only once the budget is spent, and the start still probes the addresses.
func TestAServerResolvedPastTheBudgetIsStillProbed(t *testing.T) {
	dial := &fakeDial{answering: answeringAddress}
	slow := racing(dial)
	slow.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		time.Sleep(reachBudget + 100*time.Millisecond)
		return []netip.Addr{silentAddress, answeringAddress}, nil
	}

	config, err := Parse([]byte(clientJSON(document())), slow)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if config.Endpoint != answeringAddress {
		t.Errorf("endpoint = %v, want %v", config.Endpoint, answeringAddress)
	}
}

func TestACancelledStartProbesNoFurtherAfterTheLookup(t *testing.T) {
	dial := &fakeDial{}
	cancelled := racing(dial)
	ctx, cancel := context.WithCancel(context.Background())
	cancelled.Context = ctx
	cancelled.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		cancel()
		return []netip.Addr{silentAddress, answeringAddress}, nil
	}

	config, err := Parse([]byte(clientJSON(document())), cancelled)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if config.Endpoint != silentAddress || len(dial.seen()) != 0 {
		t.Errorf("endpoint = %v after dialling %v, want the first kept with nothing dialled", config.Endpoint, dial.seen())
	}
}

func TestAServerBehindAFirstHopIsNotDialledPastIt(t *testing.T) {
	dial := &fakeDial{answering: answeringAddress}
	chained := racing(dial)
	chained.ThroughEntry = true

	config, err := Parse([]byte(clientJSON(document())), chained)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if config.Endpoint != silentAddress {
		t.Errorf("endpoint = %v, want the first %v", config.Endpoint, silentAddress)
	}
	if seen := dial.seen(); len(seen) != 0 {
		t.Errorf("dialled %v past the first hop", seen)
	}
}

func TestAnOutboundOverUDPIsNeverDialled(t *testing.T) {
	dial := &fakeDial{answering: answeringAddress}

	config, err := Parse([]byte(clientJSON(document(`"network": "tcp"`, `"network": "kcp"`))), racing(dial))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if config.Endpoint != silentAddress {
		t.Errorf("endpoint = %v, want the first %v", config.Endpoint, silentAddress)
	}
	if dialled := dial.seen(); len(dialled) > 0 {
		t.Errorf("dialled %v for a transport a TCP handshake says nothing of", dialled)
	}
}

func TestATCPHandshakeConfirmsOnlyADirectOutboundOverTCP(t *testing.T) {
	var parsed struct {
		Cases []struct {
			Outbound map[string]any `json:"outbound"`
			TCP      bool           `json:"tcp"`
		} `json:"cases"`
	}
	clienttest.Cases(t, "../../../../verqis-client/android/xray/src/test/resources/xray_tcp_cases.json", &parsed)
	if len(parsed.Cases) == 0 {
		t.Fatal("no cases in the file")
	}
	for _, testCase := range parsed.Cases {
		if got := overTCP(testCase.Outbound); got != testCase.TCP {
			t.Errorf("%v: %v, want %v", testCase.Outbound, got, testCase.TCP)
		}
	}
}

// balancer is a document whose [servers] outbounds each name a server of their
// own, the first being the config's host.
func balancer(servers int) string {
	outbounds := make([]string, 0, servers)
	for index := range servers {
		host := fmt.Sprintf("s%d.example.org", index)
		if index == 0 {
			host = "vpn.example.org"
		}
		outbounds = append(outbounds, fmt.Sprintf(`{
		  "protocol": "vless", "tag": "s%d",
		  "settings": {"address": %q, "port": 443},
		  "streamSettings": {"network": "tcp"}
		}`, index, host))
	}
	return `{
	  "inbounds": [{"listen": "10.33.0.2", "port": 10808, "protocol": "socks"}],
	  "outbounds": [` + strings.Join(outbounds, ",") + `]
	}`
}

// Silent servers of a balancer must not add a reach budget each to the start.
func TestABalancerOfSilentServersIsPreparedWithinOneBudget(t *testing.T) {
	for _, servers := range []int{1, 4, 40} {
		t.Run(fmt.Sprintf("%d servers", servers), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				silent := racing(&fakeDial{})
				started := time.Now()

				config, err := Parse([]byte(clientJSON(balancer(servers))), silent)

				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if waited := time.Since(started); waited > reachBudget {
					t.Errorf("prepared in %v, past one budget of %v", waited, reachBudget)
				}
				if config.Endpoint != silentAddress {
					t.Errorf("endpoint = %v, want the first address kept", config.Endpoint)
				}
			})
		})
	}
}

// A resolver that never answers for the spare servers of a balancer must not hold the start past the budget.
func TestSlowNamesOfABalancerAreResolvedWithinOneBudget(t *testing.T) {
	for _, servers := range []int{2, 17, 34} {
		t.Run(fmt.Sprintf("%d servers", servers), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var asked sync.WaitGroup
				var mutex sync.Mutex
				running, unbounded := 0, false
				slow := params()
				slow.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
					if host == "vpn.example.org" {
						_, bounded := ctx.Deadline()
						mutex.Lock()
						unbounded = !bounded
						mutex.Unlock()
						return []netip.Addr{answeringAddress}, nil
					}
					asked.Add(1)
					defer asked.Done()
					mutex.Lock()
					running++
					mutex.Unlock()
					<-ctx.Done()
					mutex.Lock()
					running--
					mutex.Unlock()
					return nil, ctx.Err()
				}
				started := time.Now()

				config, err := Parse([]byte(clientJSON(balancer(servers))), slow)

				waited := time.Since(started)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if waited > reachBudget {
					t.Errorf("prepared in %v, past one budget of %v", waited, reachBudget)
				}
				if config.Endpoint != answeringAddress {
					t.Errorf("endpoint = %v, want the server's own address", config.Endpoint)
				}
				asked.Wait()
				mutex.Lock()
				defer mutex.Unlock()
				if running != 0 {
					t.Errorf("%d lookups still run after the start returned", running)
				}
				if !unbounded {
					t.Error("the server the start needs was held to the budget of the spares")
				}
			})
		})
	}
}
