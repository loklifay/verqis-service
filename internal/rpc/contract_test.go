package rpc

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"verqis-service/internal/netid"
	"verqis.local/netkit/resolverprobe"
	"verqis.local/netkit/telegram"
)

// The client's tests parse these files too, so a field renamed here fails there.
var update = flag.Bool("update", false, "rewrite testdata from the values below")

// clients is the count the port status carries, a pointer so that zero is sent.
var clients = 2

// refusedPackets is what the app block dropped, a pointer as Windows counts none.
var refusedPackets int64 = 37

// firstMillis and repeatMillis are pointers, so that an answer within the millisecond is sent.
var firstMillis, repeatMillis int64 = 84, 19

var contract = []struct {
	file  string
	value any
}{
	{"status.json", StatusResult{
		State:               "connected",
		Entry:               "203.0.113.7",
		ConnectedForMilli:   90000,
		DNSGuard:            "active",
		NameRouting:         "failed",
		RoutesOwed:          true,
		Resolver:            "no_local_resolver",
		Settling:            true,
		KillSwitch:          "tunnel",
		KillSwitchShortfall: "boot",
		KillSwitchPrograms:  2,
		Invisibility:        "failed",
		AppBlock:            "active",
		AppBlockNamed:       3,
		AppBlockAsked:       4,
		Network:             "portal",
		PauseLeftMillis:     300000,
		KillSwitchLifted:    true,

		KillSwitchTrialLeftMillis: 90000,

		RetryLeftMillis: 45000,
		RetryWaitMillis: 60000,
		NetworkHeld:     true,

		CurrentNetwork: &netid.Network{
			Fingerprint: netid.Fingerprint{
				Transport: netid.TransportWiFi,
				Subnet:    "192.168.1.0/24",
				Gateway:   "192.168.1.1",
			},
			Name:       "FRITZ!Box",
			GatewayMAC: "a4:2b:b0:11:22:33",
		},
		DownByRule:    true,
		DownForPortal: true,
		StopAsked:     true,
		Stops:         3,
		Unsaved:       []string{"networkRules", "session"},
		Unanswered:    true,
		Starved:       true,
		Proxy: &ProxyStatus{
			Listening: "0.0.0.0:1080",
			Shared:    true,
			Reachable: "192.168.1.20",
			Addresses: []ProxyAddress{
				{Address: "192.168.1.20", Transport: "wifi"},
				{Address: "10.0.0.20", Transport: "ethernet"},
			},
			Clients: &clients,
			Guests:  []ProxyGuest{{ID: "2", UntilMillis: 1756403600000, LocalNetwork: true}},
		},
		ForeignTunnels: []ForeignTunnel{{
			Name:        "CloudflareWARP",
			Description: "Cloudflare WARP Interface Tunnel",
			Families:    []string{"ipv4", "ipv6"},
		}},
		DpiEngine: "blocked",
		Session: &SessionStatus{
			ServerID:      "a3f1c2",
			Container:     "amnezia-xray",
			Description:   "203.0.113.10",
			Protocol:      "xray",
			NameIsAddress: true,
			IPv6:          "bypass",
			Resolver: &SessionResolver{
				Address:   "1.1.1.1",
				Transport: "https",
				SystemDNS: true,
			},
			BaseServerID: "b7e402",

			BaseContainer:  "amnezia-awg",
			MovedByNetwork: true,

			Terms: json.RawMessage(`{"anchorServerId":"b7e402","endpointPort":51830,"answers":{"c5d310":42000}}`),
		},
		ConfigDigest: "5f1d0c3e",
		UnreachableGateways: []LocalNetworkRoute{
			{Network: "10.50.0.0/16", Gateway: "192.168.10.1"},
		},
	}},
	{"subscribe.json", SubscribeResult{Subscription: 7}},
	{"statistics.json", StatisticsParams{
		ReceivedBytes:          4096,
		SentBytes:              2048,
		SelectorReceivedBytes:  1536,
		SelectorSentBytes:      768,
		BypassReceivedBytes:    8192,
		BypassSentBytes:        512,
		LastHandshakeSeconds:   1756400000,
		HopPort:                51830,
		Hops:                   7,
		HopReverts:             2,
		HopRejected:            3,
		CoverBytes:             1024,
		CoverAnswering:         2,
		PostQuantum:            2,
		InterfaceMTU:           1400,
		InterfaceMTUIPv4:       1420,
		InterfaceMTUIPv6:       1400,
		ResolverQueries:        412,
		ResolverFailed:         3,
		ResolverServerFailures: new(int64(2)),
		ResolverRefusals:       new(int64(4)),
		SampledAtMillis:        81250,
	}},
	{"diagnostics.json", diagnostics},
	{"diagnostics_unshadowed.json", unshadowed(diagnostics)},
	{"proxy_addresses.json", ProxyAddressesResult{Addresses: []ProxyAddress{
		{Address: "192.168.1.20", Transport: "wifi"},
		{Address: "10.0.0.20", Transport: "ethernet"},
	}}},
	{"proxy_guest.json", ProxyGuestResult{Taken: true}},
	{"telegram_relay.json", TelegramRelayResult{State: "listening", Port: 1443, Held: true}},
	// Two files, as a datacenter is either reached or not.
	{"telegram_check.json", TelegramCheckResult{
		Datacenters: []telegram.Reach{{DC: 2, Endpoint: "kws2.example.com", Kind: telegram.KindFronting, Millis: 182}},
		Held:        true,
	}},
	{"telegram_check_unreached.json", TelegramCheckResult{
		Datacenters: []telegram.Reach{{DC: 4, Failure: telegram.FailureSilent}},
	}},
	{"reconfigure.json", ReconfigureResult{Applied: true, FlowsDropped: true}},
	{"reconfigure_waiting.json", ReconfigureResult{WaitsFor: "app_mode"}},
	{"network_servers.json", SetNetworkServersResult{Taken: true}},
	// Two files, as a resolver either answers or fails at a stage.
	{"resolver_check.json", CheckResolverResult{Verdict: &resolverprobe.Verdict{
		FirstMillis: &firstMillis, RepeatMillis: &repeatMillis,
	}}},
	{"resolver_check_refused.json", CheckResolverResult{Verdict: &resolverprobe.Verdict{
		Stage: resolverprobe.StageCertificate, Reason: resolverprobe.ReasonName, IssuedTo: "dns.example.net",
	}}},
	{"app_traffic.json", AppTrafficResult{
		SinceMillis:     1756400000000,
		SampledAtMillis: 81250,
		Programs: []AppTrafficProgram{{
			Path:      `C:\Program Files\Browser\browser.exe`,
			Name:      "browser.exe",
			Received:  1048576,
			Sent:      65536,
			Sandboxed: true,
		}},
	}},
	{"rule_lists.json", RuleListsResult{Digests: []string{
		"5d41402abc4b2a76b9719d911017c592ae0c1e3b8e4e3f6bd1a6c1e1b4ad3e5a",
	}}},
	{"rule_list_install.json", RuleListInstallResult{
		Digest: "5d41402abc4b2a76b9719d911017c592ae0c1e3b8e4e3f6bd1a6c1e1b4ad3e5a",
	}},
}

var diagnostics = DiagnosticsResult{
	Service: DiagnosticsService{
		Release:      "1.4.0",
		Protocol:     26,
		OS:           "10.0.26200",
		Machine:      "arm64",
		Architecture: "arm64",
		StartType:    "automatic",
		UptimeMillis: 3723000,
	},
	Tunnel: DiagnosticsTunnel{
		State:         "connected",
		Protocol:      "awg",
		SessionMillis: 61000,
		Adapter:       "Verqis",
		MTU:           1376,
		WayOut: []DiagnosticsWayOut{
			{Family: "ipv4", Index: 3, Interface: "Radmin VPN", Metric: 9281},
		},
		WayOutUnread:       []string{"ipv6"},
		Handshakes:         7,
		HandshakeGapMillis: 132000,
		Unsettled:          true,
	},
	KillSwitch: DiagnosticsKillSwitch{
		Mode:              "strict",
		State:             "tunnel",
		Filters:           14,
		Session:           true,
		Persistent:        true,
		Shortfall:         "boot",
		Permitted:         3,
		VerifiedAgoMillis: 180000,
		UnreadChecks:      2,
		History: []DiagnosticsProtection{{
			AtMillis:   1788017500000,
			Cause:      "tunnel_down",
			Mode:       "strict",
			State:      "blocking",
			Shortfall:  "boot",
			Tunnel:     true,
			Held:       true,
			ChosenOnly: true,
		}},
		Invisibility: DiagnosticsInvisibility{
			Wanted:   true,
			State:    "active",
			Filters:  12,
			Networks: 10,
			Ports:    1,
		},
	},
	DNS: DiagnosticsDNS{
		Guard:               "active",
		NameRouting:         "active",
		Resolver:            "active",
		Resolvers:           []string{"1.1.1.1", "1.0.0.1"},
		Transport:           "tls",
		Queries:             412,
		SpareAnswers:        17,
		Routes:              9,
		MostRoutes:          31,
		Refusals:            6,
		SlowestChangeMillis: 42,
		SharedAddresses:     2,
		Unrouted:            4,
		UnroutedNow:         1,
	},
	SplitTunnel: DiagnosticsSplitTunnel{
		Installed: true,
		Active:    true,
		Reason:    "mullvad",
		Mode:      "exclude",
		Chosen:    4,
		Tracked:   2,
		AppBlock:  &DiagnosticsAppBlock{Programs: 2, RefusedPackets: &refusedPackets},
	},
	Network: DiagnosticsNetwork{
		Connectivity: "validated",
		Interfaces: []DiagnosticsInterface{{
			Name:        "Wi-Fi",
			Index:       15,
			Description: "Intel(R) Wi-Fi 6E AX211 160MHz",
			State:       "up",
			MTU:         1500,
			Addresses:   []string{"192.168.1.20/24"},
			Resolvers:   []string{"192.168.1.1"},
		}},
		Routes: []DiagnosticsRoute{{
			Destination: "0.0.0.0/0",
			NextHop:     "192.168.1.1",
			Interface:   "Wi-Fi",
			Metric:      25,
		}},
		ForeignTunnels: []ForeignTunnel{{
			Name:        "CloudflareWARP",
			Description: "Cloudflare WARP Interface Tunnel",
			Families:    []string{"ipv4"},
		}},
		LoopbackResolvers: []string{"Radmin VPN"},
		Unavailable:       []string{"routes"},
		RoutesLeft:        2,
	},
	Failures: DiagnosticsFailures{
		Total: 5,
		Kept: []DiagnosticsFailure{{
			AtMillis: 1788017981000,
			Scope:    "killswitch",
			Kind:     "filter.failed",
		}},
	},
	Crashes: DiagnosticsCrashes{
		Programs: []DiagnosticsProgramCrash{
			{AtMillis: 1765404240000, Kind: "crash", Program: "verqis_client.exe", Version: "26.12.801.0",
				Module: "flutter_windows.dll", Exception: "c0000005", Offset: "00000000002f1a4c"},
		},
		Panics: DiagnosticsPanics{Count: 1, LastMillis: 1765450200000, Kind: "panic",
			Function: "verqis-service/internal/wgconf.parsePeer"},
		Stacks: DiagnosticsStacks{Count: 2, LastMillis: 1765444530250},
		Installs: []DiagnosticsInstall{{
			StartedMillis: 1765368431000, Version: "26.12.801", Action: "Install", Result: "0x80070643",
			Exit: "0x80070643", FailedPackage: "VerqisPackage", Error: "0x80070643", Restart: "None",
		}},
	},
	Sessions: []DiagnosticsSession{{
		ServerID:       "c41f9a",
		Container:      "amnezia-awg",
		Protocol:       "awg",
		StartedMillis:  1788017000000,
		DurationMillis: 3600000,
		Connected:      true,
		ReceivedBytes:  1048576,
		SentBytes:      65536,
		Stages:         []DiagnosticsStage{{Name: "interface", AfterMillis: 1250}},
		End:            "failed",
		Failure:        "adapter_failed",
		FailureStage:   "engine_exited",
		SystemError:    1072,
		EngineExit:     3,
	}},
}

// unshadowed clears the two fields the client reads first, so the fields behind
// them reach their lines.
func unshadowed(result DiagnosticsResult) DiagnosticsResult {
	result.SplitTunnel.Reason = ""
	result.KillSwitch.Persistent = false
	return result
}

func TestTheContractFilesAreWhatTheServiceSends(t *testing.T) {
	for _, entry := range contract {
		encoded, err := json.MarshalIndent(entry.value, "", "  ")
		if err != nil {
			t.Fatalf("%s: %v", entry.file, err)
		}
		encoded = append(encoded, '\n')
		path := filepath.Join("testdata", entry.file)
		if *update {
			if err := os.WriteFile(path, encoded, 0o644); err != nil {
				t.Fatalf("%s: %v", entry.file, err)
			}
			continue
		}
		stored, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v; go test ./internal/rpc -run Contract -update writes it", entry.file, err)
		}
		if !bytes.Equal(stored, encoded) {
			t.Errorf("%s differs from what the service sends; -update rewrites it, and the client's tests then say what broke:\n%s",
				entry.file, encoded)
		}
	}
}

// A zero field would let a rename pass unnoticed. Counted across one structure's
// files, since a field may be zero in the file that shows what it shadowed.
func TestTheContractFilesSetEveryField(t *testing.T) {
	zero := map[reflect.Type]map[string]int{}
	files := map[reflect.Type]int{}
	var walk func(value reflect.Value, path string, found map[string]int)
	walk = func(value reflect.Value, path string, found map[string]int) {
		switch value.Kind() {
		case reflect.Pointer:
			if value.IsNil() {
				found[path+" is nil"]++
				return
			}
			walk(value.Elem(), path, found)
		case reflect.Struct:
			for index := range value.NumField() {
				walk(value.Field(index), path+"."+jsonName(value.Type().Field(index)), found)
			}
		case reflect.Slice:
			if value.Len() == 0 {
				found[path+" is empty"]++
			}
			for index := range value.Len() {
				walk(value.Index(index), path+"[]", found)
			}
		default:
			if value.IsZero() {
				found[path+" is zero"]++
			}
		}
	}
	for _, entry := range contract {
		kind := reflect.TypeOf(entry.value)
		if zero[kind] == nil {
			zero[kind] = map[string]int{}
		}
		files[kind]++
		found := map[string]int{}
		walk(reflect.ValueOf(entry.value), kind.Name(), found)
		for path := range found {
			zero[kind][path]++
		}
	}
	for kind, paths := range zero {
		for path, count := range paths {
			if count == files[kind] {
				t.Errorf("%s in every file", path)
			}
		}
	}
}
