package main

import (
	"errors"
	"net/netip"
	"time"

	"verqis-service/internal/killswitch"
	"verqis-service/internal/logging"
	"verqis-service/internal/netstate"
	"verqis-service/internal/route"
	"verqis-service/internal/rpc"
	"verqis-service/internal/tunnel"
	"verqis-service/internal/update"
)

var startedAt = time.Now()

// machine is the host's interface and route tables, passed in so a test can
// supply any.
type machine struct {
	interfaces []route.Interface
	routes     []route.Route

	unavailable []string

	// wayOut is read only while there is a tunnel adapter to leave out.
	wayOut route.Physical
	// wayOutErr is [route.ErrNoGateway] where neither family has one.
	wayOutErr error
}

func readMachine(tunnelLUID uint64) machine {
	var host machine
	if tunnelLUID != 0 {
		host.wayOut, host.wayOutErr = route.PhysicalGateways(tunnelLUID)
	}
	interfaces, err := route.Interfaces()
	if err != nil {
		host.unavailable = append(host.unavailable, "interfaces")
	}
	host.interfaces = interfaces

	routes, err := route.Routes()
	if err != nil {
		host.unavailable = append(host.unavailable, "routes")
	}
	host.routes = routes
	return host
}

func diagnostics(controller *tunnel.Manager) rpc.DiagnosticsResult {
	session := controller.Diagnostics()
	result := diagnosticsOf(session, readMachine(session.AdapterLUID), serviceState(),
		string(netstate.Query(session.AdapterLUID)), failures())
	result.Crashes = crashReport()
	return result
}

func serviceState() rpc.DiagnosticsService {
	return rpc.DiagnosticsService{
		Release:      buildStamp,
		Protocol:     rpc.ProtocolVersion,
		OS:           osRelease(),
		Machine:      nativeMachine(),
		Architecture: update.Architecture(),
		StartType:    serviceStartType(),
		UptimeMillis: time.Since(startedAt).Milliseconds(),
	}
}

func failures() rpc.DiagnosticsFailures {
	kept, total := logging.Failures()
	answer := rpc.DiagnosticsFailures{Total: total}
	for _, failure := range kept {
		answer.Kept = append(answer.Kept, rpc.DiagnosticsFailure{
			AtMillis: failure.At.UnixMilli(),
			Scope:    failure.Kind.Scope,
			Kind:     failure.Kind.Name,
		})
	}
	return answer
}

func millisSince(moment time.Time) int64 {
	if moment.IsZero() {
		return 0
	}
	return time.Since(moment).Milliseconds()
}

func diagnosticsOf(
	session tunnel.Diagnostics,
	host machine,
	service rpc.DiagnosticsService,
	connectivity string,
	broken rpc.DiagnosticsFailures,
) rpc.DiagnosticsResult {
	adapter := adapterOf(host.interfaces, session.AdapterLUID)
	own := tunnel.OwnAdapter(session.AdapterLUID)

	return rpc.DiagnosticsResult{
		Service: service,
		Tunnel: rpc.DiagnosticsTunnel{
			State:              string(session.Snapshot.State),
			Protocol:           session.Protocol,
			SessionMillis:      session.Snapshot.ConnectedFor.Milliseconds(),
			Adapter:            adapter.Name,
			MTU:                adapter.MTU,
			WayOut:             waysOutOf(host),
			WayOutUnread:       unreadWaysOut(host),
			Handshakes:         session.Handshakes.Count,
			HandshakeGapMillis: session.Handshakes.Widest.Milliseconds(),
			Unsettled:          session.Unsettled,
		},
		KillSwitch: rpc.DiagnosticsKillSwitch{
			Mode:       string(session.KillSwitch.Mode),
			State:      string(session.KillSwitch.State),
			Filters:    session.KillSwitch.Filters,
			Session:    session.KillSwitch.Session,
			Persistent: session.KillSwitch.Persistent,
			Shortfall:  string(session.KillSwitch.Shortfall),
			Permitted:  session.KillSwitch.Permitted,

			VerifiedAgoMillis: millisSince(session.KillSwitch.VerifiedAt),
			UnreadChecks:      session.KillSwitch.Unread,
			History:           protectionOf(session.KillSwitch.History),
			Invisibility: rpc.DiagnosticsInvisibility{
				Wanted:   session.Invisibility.Wanted,
				State:    string(session.Invisibility.State),
				Filters:  session.Invisibility.Filters,
				Networks: session.Invisibility.Networks,
				Ports:    session.Invisibility.Ports,
			},
		},
		DNS: rpc.DiagnosticsDNS{
			Guard:               string(session.Snapshot.DNSGuard),
			NameRouting:         string(session.Snapshot.NameRouting),
			Resolver:            string(session.Snapshot.Resolver),
			Resolvers:           session.Resolvers,
			Transport:           session.Transport,
			Queries:             session.Names.Queries,
			SpareAnswers:        session.Names.Spare,
			Routes:              session.Names.Held.Routes,
			MostRoutes:          session.Names.Held.MostRoutes,
			Refusals:            session.Names.Held.Refusals,
			SlowestChangeMillis: session.Names.Held.Slowest.Milliseconds(),
			SharedAddresses:     session.Names.Held.Shared,
			Unrouted:            session.Names.Unrouted.Total,
			UnroutedNow:         session.Names.Unrouted.Now,
		},
		SplitTunnel: rpc.DiagnosticsSplitTunnel{
			Installed: session.SplitTunnel.Installed,
			Active:    session.SplitTunnel.Active,
			Reason:    string(session.SplitTunnel.Reason),
			Mode:      session.SplitMode,
			Chosen:    session.Chosen,
			Tracked:   session.Tracked,
			AppBlock:  appBlockOf(session.AppBlock),
		},
		Network: rpc.DiagnosticsNetwork{
			Connectivity: connectivity,
			Interfaces:   interfacesOf(host.interfaces),
			Routes:       routesOf(host.routes),
			Unavailable:  host.unavailable,
			ForeignTunnels: foreignTunnelsOf(
				route.Captures(host.interfaces, host.routes, own)),
			LoopbackResolvers: route.LoopbackResolvers(host.interfaces, own),
			RoutesLeft:        session.RoutesLeft,
		},
		Failures: broken,
		Sessions: sessionsOf(session.Sessions),
	}
}

func sessionsOf(records []tunnel.SessionRecord) []rpc.DiagnosticsSession {
	listed := make([]rpc.DiagnosticsSession, 0, len(records))
	for _, record := range records {
		entry := rpc.DiagnosticsSession{
			ServerID:       record.ServerID,
			Container:      record.Container,
			Protocol:       record.Protocol,
			StartedMillis:  record.Started.UnixMilli(),
			DurationMillis: record.Lasted.Milliseconds(),
			Connected:      record.Connected,
			ReceivedBytes:  record.ReceivedBytes,
			SentBytes:      record.SentBytes,
			Stages:         stagesOf(record.Reached),
			End:            string(record.End),
		}
		if record.End == tunnel.EndFailed {
			entry.Failure = reasonOf(record.Failure)
			detail := tunnel.FailureDetailOf(record.Failure)
			entry.FailureStage = string(detail.Stage)
			entry.SystemError = detail.SystemError
			entry.EngineExit = detail.EngineExit
		}
		listed = append(listed, entry)
	}
	return listed
}

func stagesOf(reached tunnel.SessionReached) []rpc.DiagnosticsStage {
	var listed []rpc.DiagnosticsStage
	for step, after := range reached {
		if after > 0 {
			listed = append(listed, rpc.DiagnosticsStage{
				Name: tunnel.SessionStep(step).String(), AfterMillis: after.Milliseconds(),
			})
		}
	}
	return listed
}

func protectionOf(history []killswitch.Transition) []rpc.DiagnosticsProtection {
	var listed []rpc.DiagnosticsProtection
	for _, moved := range history {
		listed = append(listed, rpc.DiagnosticsProtection{
			AtMillis:   moved.At.UnixMilli(),
			Cause:      string(moved.Cause),
			Mode:       string(moved.Mode),
			State:      string(moved.State),
			Shortfall:  string(moved.Shortfall),
			Tunnel:     moved.Tunnel,
			Held:       moved.Held,
			ChosenOnly: moved.ChosenOnly,
		})
	}
	return listed
}

// adapterOf matches by LUID because Windows may suffix a duplicate adapter name.
func adapterOf(interfaces []route.Interface, luid uint64) route.Interface {
	if luid == 0 {
		return route.Interface{}
	}
	for _, entry := range interfaces {
		if entry.LUID == luid {
			return entry
		}
	}
	return route.Interface{}
}

func waysOutOf(host machine) []rpc.DiagnosticsWayOut {
	ways := make([]rpc.DiagnosticsWayOut, 0, 2)
	for _, way := range []struct {
		family  string
		gateway route.Gateway
	}{
		{"ipv4", host.wayOut.V4},
		{"ipv6", host.wayOut.V6},
	} {
		if !way.gateway.Found() {
			continue
		}
		ways = append(ways, rpc.DiagnosticsWayOut{
			Family:    way.family,
			Index:     way.gateway.Index,
			Interface: adapterOf(host.interfaces, way.gateway.LUID).Name,
			Metric:    way.gateway.Metric,
		})
	}
	return ways
}

// unreadWaysOut names the families whose routes would not read: their absence
// from the ways out says nothing.
func unreadWaysOut(host machine) []string {
	unread := host.wayOut.Unread
	if host.wayOutErr != nil && !errors.Is(host.wayOutErr, route.ErrNoGateway) {
		unread = route.UnreadV4 | route.UnreadV6
	}
	var families []string
	if unread&route.UnreadV4 != 0 {
		families = append(families, "ipv4")
	}
	if unread&route.UnreadV6 != 0 {
		families = append(families, "ipv6")
	}
	return families
}

func interfacesOf(found []route.Interface) []rpc.DiagnosticsInterface {
	listed := make([]rpc.DiagnosticsInterface, 0, len(found))
	for _, entry := range found {
		listed = append(listed, rpc.DiagnosticsInterface{
			Name:        entry.Name,
			Index:       entry.Index,
			Description: entry.Description,
			State:       entry.State,
			MTU:         entry.MTU,
			Addresses:   prefixText(entry.Addresses),
			Resolvers:   addressText(entry.Resolvers),
		})
	}
	return listed
}

func foreignTunnelsOf(found []route.Capture) []rpc.ForeignTunnel {
	listed := make([]rpc.ForeignTunnel, 0, len(found))
	for _, capture := range found {
		families := make([]string, 0, 2)
		if capture.IPv4 {
			families = append(families, "ipv4")
		}
		if capture.IPv6 {
			families = append(families, "ipv6")
		}
		listed = append(listed, rpc.ForeignTunnel{
			Name:        capture.Name,
			Description: capture.Description,
			Families:    families,
		})
	}
	return listed
}

func routesOf(found []route.Route) []rpc.DiagnosticsRoute {
	listed := make([]rpc.DiagnosticsRoute, 0, len(found))
	for _, entry := range found {
		listed = append(listed, rpc.DiagnosticsRoute{
			Destination: entry.Destination.String(),
			NextHop:     nextHopText(entry.NextHop),
			Interface:   entry.Interface,
			Metric:      entry.Metric,
		})
	}
	return listed
}

// Windows spells "on link" as the unspecified address.
func nextHopText(address netip.Addr) string {
	if !address.IsValid() || address.IsUnspecified() {
		return ""
	}
	return address.String()
}

func prefixText(prefixes []netip.Prefix) []string {
	text := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		text = append(text, prefix.String())
	}
	return text
}

func addressText(addresses []netip.Addr) []string {
	text := make([]string, 0, len(addresses))
	for _, address := range addresses {
		text = append(text, address.String())
	}
	return text
}

func appBlockOf(report *killswitch.AppBlockReport) *rpc.DiagnosticsAppBlock {
	if report == nil {
		return nil
	}
	block := &rpc.DiagnosticsAppBlock{Programs: report.Programs}
	if report.Counted {
		refused := report.RefusedPackets
		block.RefusedPackets = &refused
	}
	return block
}
