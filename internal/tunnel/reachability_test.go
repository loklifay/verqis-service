package tunnel

import (
	"testing"

	"verqis-service/internal/netstate"
)

func TestANetworkThatStoppedCarryingIsSentWithoutTheTunnelChanging(t *testing.T) {
	manager, _ := managerUnderTunnel(t, trustedNetwork)
	answer := netstate.Validated
	manager.readReachability = func(uint64) netstate.State { return answer }
	var sent []netstate.State
	manager.OnChange = func() {
		snapshot := manager.Snapshot()
		sent = append(sent, snapshot.Network)
	}
	manager.Snapshot()

	manager.checkReachability()
	answer = netstate.Unvalidated
	manager.checkReachability()
	manager.checkReachability()

	if len(sent) != 1 || sent[0] != netstate.Unvalidated {
		t.Fatalf("the states sent carried %v, want one carrying %q", sent, netstate.Unvalidated)
	}
}

func TestNothingIsSentAboutTheNetworkWithNoTunnel(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)
	tunnel.Stop()
	answer := netstate.Validated
	manager.readReachability = func(uint64) netstate.State { return answer }
	manager.Snapshot()
	sent := 0
	manager.OnChange = func() { sent++ }

	answer = netstate.Unvalidated
	manager.checkReachability()

	if sent != 0 {
		t.Fatalf("%d states were sent with no tunnel up", sent)
	}
}

func TestTheNetworkIsAskedWithoutTheTunnelsOwnAdapter(t *testing.T) {
	manager, _ := managerUnderTunnel(t, trustedNetwork)
	manager.active = &adapterBackend{standingBackend: newStandingBackend(StateConnected), luid: 42}
	var excluded []uint64
	manager.readReachability = func(exclude uint64) netstate.State {
		excluded = append(excluded, exclude)
		return netstate.Validated
	}

	manager.Snapshot()
	manager.checkReachability()

	for _, exclude := range excluded {
		if exclude != 42 {
			t.Fatalf("the network was asked leaving out %v, want the adapter 42", excluded)
		}
	}
	if len(excluded) == 0 {
		t.Fatal("the network was never asked")
	}
}

type adapterBackend struct {
	*standingBackend
	luid uint64
}

func (b *adapterBackend) adapterLUID() uint64 { return b.luid }
