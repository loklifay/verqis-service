package awgtunnel

import (
	"net"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"
	"golang.org/x/sys/windows"
)

// A live move from a full tunnel to a server with narrower AllowedIPs keeps the
// adapter, and its weight must then be what a fresh session of that server has.
func TestTheWeightComesBackWhenTheDefaultRouteGoes(t *testing.T) {
	var weights weighing
	row := winipcfg.MibIPInterfaceRow{Family: v4, InterfaceLUID: 7, UseAutomaticMetric: true, Metric: 25}

	weights.weigh(&row, true)
	if row.UseAutomaticMetric || row.Metric != 0 {
		t.Fatalf("a default route left the weight automatic %v, metric %d", row.UseAutomaticMetric, row.Metric)
	}
	weights.weigh(&row, true)
	weights.weigh(&row, false)
	if !row.UseAutomaticMetric || row.Metric != 25 {
		t.Errorf("the weight after the default route went is automatic %v, metric %d", row.UseAutomaticMetric, row.Metric)
	}

	weights.weigh(&row, true)
	weights.weigh(&row, false)
	if !row.UseAutomaticMetric || row.Metric != 25 {
		t.Errorf("a move put back left the weight automatic %v, metric %d", row.UseAutomaticMetric, row.Metric)
	}
}

func TestAWeightNoDefaultRouteTookIsLeftAlone(t *testing.T) {
	var weights weighing
	row := winipcfg.MibIPInterfaceRow{Family: v6, InterfaceLUID: 7, Metric: 5}

	weights.weigh(&row, false)
	if row.UseAutomaticMetric || row.Metric != 5 {
		t.Errorf("a split tunnel's weight became automatic %v, metric %d", row.UseAutomaticMetric, row.Metric)
	}
	other := winipcfg.MibIPInterfaceRow{Family: v4, InterfaceLUID: 7, UseAutomaticMetric: true, Metric: 25}
	weights.weigh(&other, true)
	weights.weigh(&row, false)
	if row.UseAutomaticMetric || row.Metric != 5 {
		t.Errorf("the other family's default route moved this one's weight: automatic %v, metric %d", row.UseAutomaticMetric, row.Metric)
	}
}

// The resolver binds to the address of the tunnel, and the routes wait for it.
func TestAnAddressOfTheTunnelIsUsableAtOnce(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("not elevated, so there is no adapter to give an address to")
	}
	device, err := tun.CreateTUN("verqis-address-test", 1420)
	if err != nil {
		t.Fatalf("no adapter: %v", err)
	}
	defer device.Close()
	adapter := device.(*tun.NativeTun)
	address := net.IPv4(10, 254, 77, 2).To4()

	given := time.Now()
	if err := configureInterface(v4, &conf.Config{Interface: conf.Interface{
		Addresses: []conf.IPCidr{{IP: address, Cidr: 32}},
		TableOff:  true,
	}}, adapter); err != nil {
		t.Fatal(err)
	}
	for {
		row, err := winipcfg.LUID(adapter.LUID()).IPAddress(address)
		if err == nil && row.DadState == winipcfg.DadStatePreferred {
			break
		}
		if time.Since(given) > time.Second {
			t.Fatalf("a second later the address is not usable: %+v, %v", row, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
