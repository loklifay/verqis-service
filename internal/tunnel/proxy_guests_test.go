package tunnel

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"verqis.local/netkit/proxyport"
	"verqis.local/netkit/proxyport/porttest"
	"verqis.local/netkit/socks5"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/netid"
	"verqis-service/internal/proxy"
)

// sharedPort is a session that says it is shared on a port of loopback alone,
// since the unspecified address raises the firewall's question.
func sharedPort(t *testing.T, controller *proxyController) *proxy.Server {
	t.Helper()
	server := &proxy.Server{Port: proxyport.Port{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), User: "someone", Password: "secret",
	}, Policy: proxy.Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionBypass}}, Bypass: proxy.Direct{}}
	if err := server.Start(); err != nil {
		t.Fatalf("the port would not open: %v", err)
	}
	t.Cleanup(server.Close)
	controller.mutex.Lock()
	defer controller.mutex.Unlock()
	controller.generation++
	controller.server, controller.shared, controller.listening = server, true, server.Address()
	return server
}

func anna(until time.Time) proxyport.Guest {
	return proxyport.Guest{ID: "1", User: "anna", Password: "guest", Until: until, Local: true}
}

func TestAnInvitationIsListedWithoutItsCredentials(t *testing.T) {
	controller := newProxyController()
	sharedPort(t, controller)
	if guests := controller.Snapshot().Proxy.Guests; guests == nil || len(guests) != 0 {
		t.Fatalf("a shared port with no guests lists %v, want an empty list", guests)
	}
	until := time.Now().Add(time.Hour)

	if err := controller.admitGuest(anna(until)); err != nil {
		t.Fatalf("the guest was not let in: %v", err)
	}

	guests := controller.Snapshot().Proxy.Guests
	if len(guests) != 1 || guests[0] != (proxyport.GuestStatus{ID: "1", Until: until, Local: true}) {
		t.Errorf("the invitations are %v", guests)
	}
	if !controller.revokeGuest("1") || len(controller.Snapshot().Proxy.Guests) != 0 || len(controller.guests) != 0 {
		t.Error("the invitation outlived its end")
	}
}

func TestAPortHeardByThisMachineAloneTakesNoGuests(t *testing.T) {
	controller := newProxyController()
	if err := controller.admitGuest(anna(time.Time{})); !errors.Is(err, ErrNoGuestPort) {
		t.Errorf("no session answered %v", err)
	}
	sharedPort(t, controller)
	controller.shared = false
	if err := controller.admitGuest(anna(time.Time{})); !errors.Is(err, ErrNoGuestPort) {
		t.Errorf("a port of loopback answered %v", err)
	}
	if guests := controller.Snapshot().Proxy.Guests; guests != nil {
		t.Errorf("a port of loopback lists %v, want nothing to tell", guests)
	}
}

func TestASessionRaisedAgainLetsItsGuestsBackIn(t *testing.T) {
	controller := newProxyController()
	sharedPort(t, controller)
	if err := controller.admitGuest(anna(time.Time{})); err != nil {
		t.Fatalf("the guest was not let in: %v", err)
	}
	over := anna(time.Now().Add(-time.Minute))
	over.ID, over.User = "2", "boris"
	controller.guests = append(controller.guests, over)

	raised := sharedPort(t, controller)
	controller.mutex.Lock()
	controller.readmitGuestsLocked()
	controller.mutex.Unlock()

	if _, code := porttest.Knock(t, raised.Address(), "anna", "guest"); code != socks5.ReplySucceeded {
		t.Errorf("the guest was answered %d at the new port", code)
	}
	if len(controller.guests) != 1 {
		t.Errorf("%d invitations are kept, want the one in force", len(controller.guests))
	}
}

func TestAGuestLetInWhileAStopIsUnderWayIsNotLetInAtTheNextPort(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	sharedPort(t, manager.proxy)
	decided := manager.decideStop(false, true, EndStopped)
	if err := manager.AdmitProxyGuest(anna(time.Time{})); err != nil {
		t.Fatalf("the port still open refused the guest: %v", err)
	}
	manager.finishStop(decided)

	raised := sharedPort(t, manager.proxy)
	manager.proxy.mutex.Lock()
	manager.proxy.readmitGuestsLocked()
	manager.proxy.mutex.Unlock()

	if guests := raised.Guests(); len(guests) != 0 {
		t.Errorf("the next port holds %v", guests)
	}
	if err := manager.AdmitProxyGuest(anna(time.Time{})); err != nil || len(manager.proxy.guests) != 1 {
		t.Errorf("a guest of the next session is not kept: %v", err)
	}
}

func TestAStartRefusedOverALiveSessionLeavesItsGuests(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	sharedPort(t, manager.proxy)
	manager.proxy.state = StateConnected
	manager.active = manager.proxy
	if err := manager.AdmitProxyGuest(anna(time.Time{})); err != nil {
		t.Fatalf("the guest was not let in: %v", err)
	}

	if err := manager.Start([]byte(sampleConfig)); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("the start over a live session answered %v", err)
	}

	if len(manager.proxy.guests) != 1 {
		t.Error("the guest of the live session was forgotten")
	}
	later := anna(time.Time{})
	later.ID, later.User = "2", "boris"
	if err := manager.AdmitProxyGuest(later); err != nil || len(manager.proxy.guests) != 2 {
		t.Errorf("a guest let in after the refused start is not kept: %v", err)
	}
}

func TestGuestsOutliveARestartAndNoStartOrStopOfAHand(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("could not hold a port: %v", err)
	}
	defer held.Close()
	busy := []byte(proxyJSON(fmt.Sprintf(
		`{"mode": "loopback", "port": %d, "user": "someone", "password": "secret"}`, held.Addr().(*net.TCPAddr).Port,
	)))
	for name, c := range map[string]struct {
		act  func(*Manager)
		kept int
	}{
		"a restart of the service": {func(m *Manager) { _ = m.start([]byte("{}"), originRestart, m.intent) }, 1},
		"the end of a pause":       {func(m *Manager) { _ = m.start(busy, originResume, m.intent) }, 0},
		"a start of the client":    {func(m *Manager) { _ = m.Start(busy) }, 0},
		"a start held for a network": {func(m *Manager) {
			standIn(m, netid.Fingerprint{})
			_ = m.Start([]byte(waitingConfig))
		}, 0},
		"a start whose config is refused": {func(m *Manager) { _ = m.Start([]byte("{}")) }, 1},
		"a stop":                          {func(m *Manager) { m.Stop(false) }, 0},
		"a stop for a switch":             {(*Manager).StopForSwitch, 0},
	} {
		t.Run(name, func(t *testing.T) {
			manager, _ := managerWithOwnStores(t)
			manager.proxy.guests = []proxyport.Guest{anna(time.Time{})}

			c.act(manager)

			if kept := len(manager.proxy.guests); kept != c.kept {
				t.Errorf("%d invitations are kept, want %d", kept, c.kept)
			}
		})
	}
}
