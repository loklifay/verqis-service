package xray

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"

	"verqis-service/internal/route"
)

func TestClosingTheStackTakesTheAdapterAway(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, refuseIPv6 := range []bool{false, true} {
		const name = "verqisstack0"
		raised, err := startStack(name, 1400, "socks5://127.0.0.1:1", refuseIPv6)
		if err != nil {
			t.Skipf("no adapter to raise here: %v", err)
		}
		if _, err := net.InterfaceByName(name); err != nil {
			raised.Close()
			t.Fatalf("the adapter is not there after the start: %v", err)
		}

		closed := make(chan struct{})
		go func() {
			raised.Close()
			close(closed)
		}()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatalf("refusing IPv6 %v: Close did not return", refuseIPv6)
		}

		deadline := time.Now().Add(2 * time.Second)
		for {
			if _, err := net.InterfaceByName(name); err != nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("refusing IPv6 %v: %s outlived the closed stack", refuseIPv6, name)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// A kernel can keep IPv6 off for every new device (`disable_ipv6`), and then
// refuses the family's address: the session rises on IPv4 alone.
func TestAnAdapterTheKernelKeepsIPv6OffRisesOnIPv4(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	disabled, err := os.ReadFile("/proc/sys/net/ipv6/conf/default/disable_ipv6")
	if err == nil && strings.TrimSpace(string(disabled)) != "1" {
		t.Skip("IPv6 is on here; the stand runs this with disable_ipv6")
	}
	const name = "verqisstack0"
	raised, err := startStack(name, 1400, "socks5://127.0.0.1:1", true)
	if err != nil {
		t.Skipf("no adapter to raise here: %v", err)
	}
	defer raised.Close()
	adapter, err := route.Find(name, adapterTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Clear()

	if err := adapter.Apply(planFor(&Config{IPv6: IPv6Refused}, route.CarriesIPv6(name))); err != nil {
		t.Fatalf("the adapter was not set up: %v", err)
	}
}

// The adapter comes up while the core still remembers the machine's addresses without it.
func TestAProgramBehindTheAdapterIsToldFromTheService(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("no curl to open a flow with")
	}
	port := namedOutbounds(t, "curl", saying(t, "chosen"), saying(t, "rest"))
	if _, err := xnet.IsLocal(net.IPv4(127, 0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	session, err := Start(&Config{
		Document:  []byte(`{"outbounds":[{"protocol":"freedom"}]}`),
		Endpoint:  netip.MustParseAddr("192.0.2.1"),
		SocksPort: port,
		MTU:       1400,
		IPv6:      IPv6Refused,
	})
	if err != nil {
		t.Skipf("no adapter to raise here: %v", err)
	}
	defer session.Close()

	answer, err := exec.Command(curl, "-sS", "-m", "10", "http://"+elsewhere.String()).CombinedOutput()
	if err != nil || string(answer) != "chosen" {
		t.Errorf("a program behind the adapter was answered %q (%v), want its own outbound", answer, err)
	}
	if counters, err := session.Statistics(); err != nil || counters.SentBytes == 0 {
		t.Errorf("nothing went through the adapter: %+v, %v", counters, err)
	}
}
