package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"verqis-service/internal/killswitch"
	"verqis-service/internal/route"
	"verqis-service/internal/rpc"
	"verqis-service/internal/splittunnel"
	"verqis-service/internal/tunnel"
)

const tunnelLUID = 0x1234

func fakeMachine() machine {
	return machine{
		interfaces: []route.Interface{
			{
				Name:        "Verqis",
				Description: "Wintun Userspace Tunnel",
				Index:       12,
				LUID:        tunnelLUID,
				State:       "up",
				MTU:         1420,
				Addresses:   []netip.Prefix{netip.MustParsePrefix("10.8.1.2/32")},
				Resolvers:   []netip.Addr{netip.MustParseAddr("10.8.1.1")},
			},
			{
				Name:      "Wi-Fi",
				Index:     7,
				LUID:      0x5678,
				State:     "up",
				MTU:       1500,
				Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.1.5/24")},
			},
		},
		routes: []route.Route{
			{
				Destination: netip.MustParsePrefix("0.0.0.0/0"),
				NextHop:     netip.MustParseAddr("192.168.1.1"),
				Interface:   "Wi-Fi",
				Index:       7,
				Metric:      25,
			},
			{
				Destination: netip.MustParsePrefix("10.8.1.2/32"),
				NextHop:     netip.IPv4Unspecified(),
				Interface:   "Verqis",
				Index:       12,
			},
		},
	}
}

func fakeSession() tunnel.Diagnostics {
	return tunnel.Diagnostics{
		Snapshot: tunnel.Snapshot{
			State:        tunnel.StateConnected,
			ConnectedFor: 90 * time.Second,
			DNSGuard:     killswitch.DNSGuardActive,
		},
		KillSwitch: killswitch.Report{
			Mode:      killswitch.Strict,
			State:     killswitch.StateBlocking,
			Filters:   24,
			Session:   true,
			Permitted: 2,
		},
		Protocol:    "awg",
		AdapterLUID: tunnelLUID,
		Resolvers:   []string{"10.8.1.1", "1.1.1.1"},
		SplitTunnel: splittunnel.Status{Installed: true, Active: true},
		SplitMode:   "exclude",
		Chosen:      3,
		Tracked:     2,
	}
}

func fakeService() rpc.DiagnosticsService {
	return rpc.DiagnosticsService{
		Release:      "20261206-120000",
		Protocol:     rpc.ProtocolVersion,
		OS:           "Windows 10.0.26200",
		StartType:    "automatic",
		UptimeMillis: 60000,
	}
}

func TestDiagnosticsNamesTheTunnelAdapter(t *testing.T) {
	report := diagnosticsOf(fakeSession(), fakeMachine(), fakeService(), "validated", rpc.DiagnosticsFailures{})

	if report.Tunnel.Adapter != "Verqis" {
		t.Errorf("the adapter is %q", report.Tunnel.Adapter)
	}
	if report.Tunnel.MTU != 1420 {
		t.Errorf("the MTU is %d", report.Tunnel.MTU)
	}
	if report.Tunnel.SessionMillis != 90000 {
		t.Errorf("the session is %d ms", report.Tunnel.SessionMillis)
	}
}

// Ethernet lost its default route and the engine's socket went out by Radmin
// VPN's fallback one, visible only in the tunnel's log.
func TestDiagnosticsNamesTheWayOutOfEachFamily(t *testing.T) {
	host := fakeMachine()
	host.interfaces = append(host.interfaces, route.Interface{
		Name: "Radmin VPN", Index: 3, LUID: 0x9abc, State: "up",
	})
	host.wayOut = route.Physical{V4: route.Gateway{LUID: 0x9abc, Index: 3, Metric: 9281}}

	report := diagnosticsOf(fakeSession(), host, fakeService(), "validated", rpc.DiagnosticsFailures{})

	ways := report.Tunnel.WayOut
	if len(ways) != 1 {
		t.Fatalf("the ways out are %+v, want IPv4 alone", ways)
	}
	if ways[0] != (rpc.DiagnosticsWayOut{Family: "ipv4", Index: 3, Interface: "Radmin VPN", Metric: 9281}) {
		t.Errorf("the way out is %+v", ways[0])
	}
}

// A family whose routes would not read is named, so its absence from the ways
// out is not taken for none. A family confirmed without one is not.
func TestDiagnosticsNamesTheWaysOutThatWouldNotRead(t *testing.T) {
	failed := errors.New("the table would not read")
	for name, want := range map[string]struct {
		wayOut route.Physical
		err    error
		unread []string
	}{
		"read, IPv6 without one": {wayOut: route.Physical{V4: route.Gateway{LUID: 0x5678, Index: 12}}},
		"IPv6 unread":            {wayOut: route.Physical{V4: route.Gateway{LUID: 0x5678, Index: 12}, Unread: route.UnreadV6}, unread: []string{"ipv6"}},
		"neither has one":        {err: route.ErrNoGateway},
		"neither read":           {err: failed, unread: []string{"ipv4", "ipv6"}},
	} {
		t.Run(name, func(t *testing.T) {
			host := fakeMachine()
			host.wayOut, host.wayOutErr = want.wayOut, want.err

			report := diagnosticsOf(fakeSession(), host, fakeService(), "validated", rpc.DiagnosticsFailures{})

			if !slices.Equal(report.Tunnel.WayOutUnread, want.unread) {
				t.Errorf("unread ways out %v, want %v", report.Tunnel.WayOutUnread, want.unread)
			}
		})
	}
}

func TestDiagnosticsCarriesTheHandshakesOfTheSession(t *testing.T) {
	session := fakeSession()
	session.Handshakes = tunnel.HandshakeHistory{Count: 7, Widest: 132 * time.Second}

	report := diagnosticsOf(session, fakeMachine(), fakeService(), "validated", rpc.DiagnosticsFailures{})

	if report.Tunnel.Handshakes != 7 || report.Tunnel.HandshakeGapMillis != 132000 {
		t.Errorf("the handshakes are %d with a widest gap of %d ms",
			report.Tunnel.Handshakes, report.Tunnel.HandshakeGapMillis)
	}
}

// A report gathered across a change of session says so.
func TestDiagnosticsSaysWhenTheSessionChangedUnderIt(t *testing.T) {
	session := fakeSession()
	session.Unsettled = true

	report := diagnosticsOf(session, fakeMachine(), fakeService(), "validated", rpc.DiagnosticsFailures{})

	if !report.Tunnel.Unsettled {
		t.Error("a report gathered across two sessions passed for one")
	}
}

func TestDiagnosticsSaysWhenTheKillSwitchWasLastConfirmed(t *testing.T) {
	session := fakeSession()
	session.KillSwitch.VerifiedAt = time.Now().Add(-3 * time.Minute)
	session.KillSwitch.Unread = 2

	report := diagnosticsOf(session, fakeMachine(), fakeService(), "validated", rpc.DiagnosticsFailures{})

	if ago := report.KillSwitch.VerifiedAgoMillis; ago < 180000 || ago > 190000 {
		t.Errorf("confirmed %d ms ago, want three minutes", ago)
	}
	if report.KillSwitch.UnreadChecks != 2 {
		t.Errorf("%d unread checks, want 2", report.KillSwitch.UnreadChecks)
	}

	never := diagnosticsOf(fakeSession(), fakeMachine(), fakeService(), "validated", rpc.DiagnosticsFailures{})
	if never.KillSwitch.VerifiedAgoMillis != 0 {
		t.Errorf("a set never confirmed reads as confirmed %d ms ago", never.KillSwitch.VerifiedAgoMillis)
	}
}

func TestDiagnosticsCountsTheRoutesLeftToTakeBack(t *testing.T) {
	session := fakeSession()
	session.RoutesLeft = 2

	report := diagnosticsOf(session, fakeMachine(), fakeService(), "validated", rpc.DiagnosticsFailures{})

	if report.Network.RoutesLeft != 2 {
		t.Errorf("%d routes left to take back, want 2", report.Network.RoutesLeft)
	}
}

// A tunnel can report connected before Windows registers its interface.
func TestDiagnosticsLeavesTheAdapterEmptyWithoutALUID(t *testing.T) {
	session := fakeSession()
	session.AdapterLUID = 0
	report := diagnosticsOf(session, fakeMachine(), fakeService(), "validated", rpc.DiagnosticsFailures{})

	if report.Tunnel.Adapter != "" || report.Tunnel.MTU != 0 {
		t.Errorf("named %q with MTU %d", report.Tunnel.Adapter, report.Tunnel.MTU)
	}
}

func TestDiagnosticsOfAnIdleMachineKeepsEverySection(t *testing.T) {
	session := tunnel.Diagnostics{
		Snapshot:   tunnel.Snapshot{State: tunnel.StateDisconnected},
		KillSwitch: killswitch.Report{Mode: killswitch.Off, State: killswitch.StateOff},
		SplitMode:  "off",
	}
	report := diagnosticsOf(session, machine{unavailable: []string{"routes"}},
		fakeService(), "", rpc.DiagnosticsFailures{})

	if report.Tunnel.State != string(tunnel.StateDisconnected) {
		t.Errorf("the tunnel is %q", report.Tunnel.State)
	}
	if report.KillSwitch.Filters != 0 || report.KillSwitch.Session {
		t.Errorf("the kill switch holds %+v", report.KillSwitch)
	}
	if report.SplitTunnel.Installed {
		t.Error("the driver claims to be installed")
	}
	if len(report.Network.Unavailable) != 1 || report.Network.Unavailable[0] != "routes" {
		t.Errorf("the unreadable tables are %v", report.Network.Unavailable)
	}
	if report.Network.Connectivity != "" {
		t.Errorf("connectivity is %q, want the word for «it would not say»",
			report.Network.Connectivity)
	}
}

func TestDiagnosticsLeavesAnOnLinkNextHopEmpty(t *testing.T) {
	report := diagnosticsOf(fakeSession(), fakeMachine(), fakeService(), "validated", rpc.DiagnosticsFailures{})

	if len(report.Network.Routes) != 2 {
		t.Fatalf("%d routes", len(report.Network.Routes))
	}
	if report.Network.Routes[0].NextHop != "192.168.1.1" {
		t.Errorf("the gateway is %q", report.Network.Routes[0].NextHop)
	}
	if report.Network.Routes[1].NextHop != "" {
		t.Errorf("the on-link next hop is %q", report.Network.Routes[1].NextHop)
	}
}

// WARP routes most of the public space and puts its resolver on the loopback.
// Our own adapter's include-mode halves are not a capture.
func TestDiagnosticsNamesTheTunnelsThatTakeTheTraffic(t *testing.T) {
	host := fakeMachine()
	host.interfaces = append(host.interfaces, route.Interface{
		Name:        "CloudflareWARP",
		Description: "Cloudflare WARP Interface Tunnel",
		Index:       20,
		LUID:        0x9abc,
		State:       "up",
		Resolvers:   []netip.Addr{netip.MustParseAddr("127.0.2.2")},
	})
	for _, index := range []uint32{12, 20} {
		for _, destination := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			host.routes = append(host.routes, route.Route{
				Destination: netip.MustParsePrefix(destination),
				Index:       index,
			})
		}
	}

	report := diagnosticsOf(fakeSession(), host, fakeService(), "validated", rpc.DiagnosticsFailures{})

	tunnels := report.Network.ForeignTunnels
	if len(tunnels) != 1 || tunnels[0].Name != "CloudflareWARP" ||
		len(tunnels[0].Families) != 1 || tunnels[0].Families[0] != "ipv4" {
		t.Errorf("the other tunnels are %+v", tunnels)
	}
	if resolvers := report.Network.LoopbackResolvers; len(resolvers) != 1 ||
		resolvers[0] != "CloudflareWARP" {
		t.Errorf("the loopback resolvers are %v", resolvers)
	}
	if index := report.Network.Interfaces[0].Index; index != 12 {
		t.Errorf("the tunnel adapter is interface %d", index)
	}
}

// An empty list rather than an absent one tells the client the question was asked.
func TestDiagnosticsOfAMachineWithNoOtherTunnelSaysNone(t *testing.T) {
	encoded, err := json.Marshal(diagnosticsOf(fakeSession(), fakeMachine(),
		fakeService(), "validated", rpc.DiagnosticsFailures{}))
	if err != nil {
		t.Fatalf("the snapshot does not encode: %v", err)
	}
	for _, field := range []string{`"foreignTunnels":[]`, `"loopbackResolvers":[]`} {
		if !strings.Contains(string(encoded), field) {
			t.Errorf("the snapshot carries no %s", field)
		}
	}
}

func TestDiagnosticsEncodesNoSecret(t *testing.T) {
	encoded, err := json.Marshal(diagnosticsOf(fakeSession(), fakeMachine(),
		fakeService(), "validated", rpc.DiagnosticsFailures{}))
	if err != nil {
		t.Fatalf("the snapshot does not encode: %v", err)
	}

	text := strings.ToLower(string(encoded))
	for _, word := range []string{
		"privatekey", "presharedkey", "password", "psk", "secret",
		".exe", "c:\\", "wg0.conf",
	} {
		if strings.Contains(text, word) {
			t.Errorf("the snapshot carries %q", word)
		}
	}
}

func TestDiagnosticsListsTheSessionsWithTheReasonOfAFailure(t *testing.T) {
	session := fakeSession()
	started := time.UnixMilli(1_763_100_000_000)
	session.Sessions = []tunnel.SessionRecord{
		{
			ServerID: "s1", Container: "amnezia-awg", Protocol: "awg",
			Started: started, Lasted: 5 * time.Second,
			End: tunnel.EndFailed, Failure: tunnel.ErrAdapterFailed,
		},
		{
			Protocol: "xray", Started: started.Add(time.Minute), Lasted: time.Hour,
			Connected: true, ReceivedBytes: 4096, SentBytes: 1024,
			Reached: tunnel.SessionReached{
				tunnel.ReachedServer: 40 * time.Millisecond, tunnel.ReachedInterface: 1250 * time.Millisecond,
			},
		},
	}

	report := diagnosticsOf(session, fakeMachine(), fakeService(), "validated", rpc.DiagnosticsFailures{})

	want := []rpc.DiagnosticsSession{
		{
			ServerID: "s1", Container: "amnezia-awg", Protocol: "awg",
			StartedMillis: 1_763_100_000_000, DurationMillis: 5000,
			End: "failed", Failure: "adapter_failed",
		},
		{
			Protocol: "xray", StartedMillis: 1_763_100_060_000, DurationMillis: 3_600_000,
			Connected: true, ReceivedBytes: 4096, SentBytes: 1024,
			Stages: []rpc.DiagnosticsStage{
				{Name: "resolved", AfterMillis: 40}, {Name: "interface", AfterMillis: 1250},
			},
		},
	}
	if !reflect.DeepEqual(report.Sessions, want) {
		t.Errorf("the sessions are %+v, want %+v", report.Sessions, want)
	}
}

func TestDiagnosticsBeforeTheFirstSessionSendsAnEmptyList(t *testing.T) {
	encoded, err := json.Marshal(diagnosticsOf(tunnel.Diagnostics{}, machine{},
		fakeService(), "", rpc.DiagnosticsFailures{}))
	if err != nil {
		t.Fatalf("the snapshot does not encode: %v", err)
	}
	if !strings.Contains(string(encoded), `"sessions":[]`) {
		t.Errorf("the snapshot carries no empty session list: %s", encoded)
	}
}
