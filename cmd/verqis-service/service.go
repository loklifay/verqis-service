package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"verqis-service/internal/addrlist"
	"verqis-service/internal/dataroot"
	"verqis-service/internal/dnsroute"
	"verqis-service/internal/geostore"
	"verqis-service/internal/jsonstore"
	"verqis-service/internal/logging"
	"verqis-service/internal/loglife"
	"verqis-service/internal/netrules"
	"verqis-service/internal/pipe"
	"verqis-service/internal/porthold"
	"verqis-service/internal/route"
	"verqis-service/internal/rpc"
	"verqis-service/internal/splittunnel"
	"verqis-service/internal/tgrelay"
	"verqis-service/internal/tunnel"
	"verqis-service/internal/update"

	"verqis.local/netkit/proxyport"
	"verqis.local/netkit/resolverprobe"
	"verqis.local/netkit/rulelist"
	"verqis.local/netkit/telegram"
	"verqis.local/wgextras"
)

// buildStamp is set through -ldflags and tells one build from another.
var buildStamp = "dev"

// shutdownGrace is how long the session gets to come down, counted from the
// stop's arrival, and resetGrace what a tunnel that did not is cleared in.
// The unit's TimeoutStopSec on Linux leaves room above both.
const (
	shutdownGrace = 30 * time.Second
	resetGrace    = 5 * time.Second

	// stopSlack is what a stop gets past its end before it is left behind.
	stopSlack = 2 * time.Second
)

// stopPlan is one stop of the service: when it is to be over, and whom to
// tell as each of its stages ends.
type stopPlan struct {
	by     time.Time
	staged func()
}

func planStop() stopPlan {
	return stopPlan{by: time.Now().Add(shutdownGrace + resetGrace)}
}

func (p stopPlan) left() time.Duration { return max(time.Until(p.by), 0) }

func (p stopPlan) stageDone() {
	if p.staged != nil {
		p.staged()
	}
}

var errPipeUnavailable = errors.New("the pipe could not be opened")

// deaf answers once if accepting stops for good.
func serve() (controller *tunnel.Manager, listener net.Listener, deaf <-chan error, err error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, nil, nil, err
	}
	// First, so a second copy learns the name is taken before it resets the live copy.
	listener, err = pipe.Listen()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", errPipeUnavailable, err)
	}
	server := rpc.NewServer()
	states := &stateRelay{server: server}
	controller, err = tunnel.NewManager(executable, tunnel.Listeners{
		OnChange:     states.broadcast,
		OnStatistics: func(statistics tunnel.Statistics) { broadcastStatistics(server, statistics) },
		OnError: func(failure error) {
			server.Broadcast(rpc.NotifyError, rpc.ErrorParams{Reason: reasonOf(failure)})
		},
	})
	if err != nil {
		listener.Close()
		return nil, nil, nil, err
	}
	// Before the pipe answers anyone: until it is read, the log is no one's.
	data, rootErr := dataroot.Root()
	if rootErr == nil {
		owner.load(filepath.Join(data, "owner.json"))
		logLifetime.Load(filepath.Join(data, "log-until.json"))
	}
	// Before Reset: removing a leftover tunnel service can wait ten seconds on the SCM.
	controller.RestoreKillSwitch()
	// After the kill switch, which decides whether its flows may leave.
	if rootErr == nil {
		telegramRelay = tgrelay.New(data, controller.Egress)
		controller.OnEgress(telegramRelay.EgressMoved)
		controller.OnNetworkMoved = telegramRelay.NetworkMoved
		telegramRelay.Restore()
	}
	// After every listener: rules read late raise a network pass, which tells them.
	controller.RestoreNetworkRules()
	controller.RestoreInvisibility()
	controller.SweepLeftovers()
	controller.VerifyKillSwitch()
	// After Reset, so a rule raising a tunnel does not race removal of a leftover adapter.
	controller.ResetThen(controller.WatchNetwork)

	states.attach(controller.Snapshot)
	background := register(server, controller, states)
	go background()

	ended := make(chan error, 1)
	go accept(server, listener, ended)
	return controller, listener, ended, nil
}

func broadcastStatistics(server *rpc.Server, statistics tunnel.Statistics) {
	server.BroadcastStatistics(rpc.NotifyStatistics, rpc.StatisticsParams{
		ReceivedBytes:          statistics.ReceivedBytes,
		SentBytes:              statistics.SentBytes,
		SelectorReceivedBytes:  statistics.SelectorReceivedBytes,
		SelectorSentBytes:      statistics.SelectorSentBytes,
		BypassReceivedBytes:    statistics.BypassReceivedBytes,
		BypassSentBytes:        statistics.BypassSentBytes,
		LastHandshakeSeconds:   handshakeSeconds(statistics.LastHandshake),
		HopPort:                statistics.Hop.Port,
		Hops:                   statistics.Hop.Hops,
		HopReverts:             statistics.Hop.Reverts,
		HopRejected:            statistics.Hop.Rejected,
		CoverBytes:             statistics.CoverBytes,
		CoverAnswering:         statistics.CoverAnswering,
		PostQuantum:            statistics.PostQuantum,
		InterfaceMTU:           statistics.InterfaceSizes.Smaller(),
		InterfaceMTUIPv4:       apartOnly(statistics.InterfaceSizes).IPv4,
		InterfaceMTUIPv6:       apartOnly(statistics.InterfaceSizes).IPv6,
		ResolverQueries:        statistics.Names.Asked,
		ResolverFailed:         statistics.Names.Silent,
		ResolverServerFailures: countedNames(statistics.Names, statistics.Names.ServerFailures),
		ResolverRefusals:       countedNames(statistics.Names, statistics.Names.Refusals),
		SampledAtMillis:        sampledAtMillis(statistics.Sampled),
	})
}

// countedNames is [count], nil where no name was asked.
func countedNames(names dnsroute.Counts, count int64) *int64 {
	if names.Asked == 0 {
		return nil
	}
	return &count
}

func sampledAtMillis(sampled time.Time) int64 {
	if sampled.IsZero() {
		return 0
	}
	return sampled.Sub(startedAt).Milliseconds()
}

const (
	acceptFailureLimit = 10
	acceptRetryPause   = 200 * time.Millisecond

	// clientLimit is far above what windows open, and bounds memory held by idle connections.
	clientLimit = 32
)

// accept and each client goroutine recover, since a panic would take down the
// process holding the kill switch filters. Any end other than a closed listener
// goes to deaf.
func accept(server *rpc.Server, listener net.Listener, deaf chan<- error) {
	defer logging.RecoverInto("accepting clients", func(err error) { deaf <- err })
	failures := 0
	slots := make(chan struct{}, clientLimit)
	var turnedAway time.Time
	for {
		connection, err := listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			failures++
			if failures == acceptFailureLimit {
				deaf <- fmt.Errorf("accepting clients: %w", err)
				return
			}
			logging.Printf("accepting a client failed: %v", err)
			time.Sleep(acceptRetryPause)
			continue
		}
		failures = 0
		select {
		case slots <- struct{}{}:
		default:
			if time.Since(turnedAway) > time.Minute {
				turnedAway = time.Now()
				logging.Printf("a caller was turned away: %d clients are connected", clientLimit)
			}
			connection.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer logging.Recover("serving a client")
			server.Serve(connection)
		}()
	}
}

// stateRelay reads and sends every state under one lock, so a subscriber gets
// states in the order they were read.
type stateRelay struct {
	mutex  sync.Mutex
	server *rpc.Server
	read   func() tunnel.Snapshot
}

// apartOnly keeps the sizes of the families where both are read and differ.
func apartOnly(sizes route.Sizes) route.Sizes {
	if sizes.IPv4 == 0 || sizes.IPv6 == 0 || sizes.IPv4 == sizes.IPv6 {
		return route.Sizes{}
	}
	return sizes
}

// broadcast sends the state as it stands now, read under the lock.
func (r *stateRelay) broadcast() {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	// Nobody can have subscribed before the manager is attached.
	if r.read == nil {
		return
	}
	r.server.Broadcast(rpc.NotifyState, statusOf(r.read()))
}

// attach gives the relay the state to read once the manager has started up.
func (r *stateRelay) attach(read func() tunnel.Snapshot) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.read = read
}

func (r *stateRelay) subscribe(conn *rpc.Conn, statistics bool, owner string) uint64 {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	number := r.server.Subscribe(conn, statistics, owner)
	_ = conn.Notify(rpc.NotifyState, statusOf(r.read()))
	return number
}

// localPorts ties the ports a window opened to the local network to the
// connection that named them: a window gone without closing its page takes
// them along, and one still running names them again when it reconnects.
type localPorts struct {
	mutex  sync.Mutex
	owner  *rpc.Conn
	permit func(ports []uint16)
	// admit lets the drop in as a request is let in.
	admit func() (release func(), err error)
}

func (p *localPorts) set(conn *rpc.Conn, ports []uint16) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if p.owner != conn {
		go p.dropWith(conn)
	}
	p.owner = conn
	p.permit(ports)
}

func (p *localPorts) dropWith(conn *rpc.Conn) {
	<-conn.Context().Done()
	release, err := p.admit()
	if err != nil {
		return
	}
	defer release()
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if p.owner != conn {
		return
	}
	p.owner = nil
	p.permit(nil)
}

// register adds the handlers and hands back the background work they need,
// for the running service to start: a test of the handlers has no controller.
func register(server *rpc.Server, controller *tunnel.Manager, states *stateRelay) (background func()) {
	background = registerPlatform(server, controller)
	ports := &localPorts{permit: controller.PermitLocalPorts, admit: controller.Admit}
	server.Handle(rpc.MethodVersion, func(*rpc.Conn, json.RawMessage) (any, error) {
		return rpc.VersionResult{
			Protocol: rpc.ProtocolVersion, Service: buildStamp, Platform: update.Platform(), DNSRecords: true,
			Categories: true, NetworkResolver: true,
			QUICCheck: true, KillSwitchTrial: returnsAfterDying(),
		}, nil
	})

	server.Handle(rpc.MethodSubscribe, func(conn *rpc.Conn, params json.RawMessage) (any, error) {
		wanted := rpc.SubscribeParams{}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &wanted); err != nil {
				return nil, rpc.ErrInvalidParams
			}
		}
		return rpc.SubscribeResult{Subscription: states.subscribe(conn, wanted.Wanted(), callerOf(conn))}, nil
	})

	// From the call connection: a fresh subscription would cut off what is queued on the open one.
	server.Handle(rpc.MethodSubscriptionStatistics, decodingOr(rpc.ErrInvalidParams, func(conn *rpc.Conn, wanted rpc.SubscriptionStatisticsParams) (any, error) {
		if !server.WantStatistics(wanted.Subscription, callerOf(conn), wanted.Statistics) {
			return nil, rpc.ErrInvalidParams
		}
		return struct{}{}, nil
	}))

	server.Handle(rpc.MethodStart, func(conn *rpc.Conn, params json.RawMessage) (any, error) {
		var start rpc.StartParams
		if err := json.Unmarshal(params, &start); err != nil || len(start.Config) == 0 {
			return nil, rpc.ErrInvalidConfig
		}
		// Until the owner is taken, so the teardown writes down the one of the last start.
		release, err := controller.Admit()
		if err != nil {
			return nil, asFailure(err)
		}
		defer release()
		accepted, err := controller.StartOrdered(start.Config, orderOf(start.Order))
		if errors.Is(err, tunnel.ErrOvertaken) {
			logging.Printf("a start was dropped: its window had stopped since")
			return struct{}{}, nil
		}
		if err != nil {
			return nil, asFailure(err)
		}
		owner.take(callerOf(conn), accepted)
		return struct{}{}, nil
	})

	server.Handle(rpc.MethodStop, changing(controller, func(_ *rpc.Conn, params json.RawMessage) (any, error) {
		var request rpc.StopParams
		if len(params) > 0 {
			if err := json.Unmarshal(params, &request); err != nil {
				return nil, rpc.ErrInvalidConfig
			}
		}
		made := controller.StopOrdered(orderOf(request.Order), func() {
			switch {
			case request.Switching && !request.OpenNetwork:
				controller.StopForSwitch()
			case request.Interim && !request.OpenNetwork:
				controller.StopInterim()
			default:
				controller.Stop(request.OpenNetwork)
			}
		})
		if !made {
			logging.Printf("a stop was dropped: its window had started or stopped since")
		}
		return struct{}{}, nil
	}))

	server.Handle(rpc.MethodPause, changing(controller, func(_ *rpc.Conn, params json.RawMessage) (any, error) {
		var request rpc.PauseParams
		if err := json.Unmarshal(params, &request); err != nil || request.UntilMillis <= 0 {
			return nil, rpc.ErrInvalidConfig
		}
		until := time.UnixMilli(request.UntilMillis)
		if err := controller.Pause(until, request.OpenNetwork); err != nil {
			return nil, asFailure(err)
		}
		return struct{}{}, nil
	}))

	server.Handle(rpc.MethodPauseResume, changing(controller, func(*rpc.Conn, json.RawMessage) (any, error) {
		if err := controller.ResumeNow(); err != nil {
			return nil, asFailure(err)
		}
		return struct{}{}, nil
	}))

	server.Handle(rpc.MethodPortHopping, changing(controller, func(_ *rpc.Conn, params json.RawMessage) (any, error) {
		var request rpc.PortHoppingParams
		if len(params) > 0 && json.Unmarshal(params, &request) != nil {
			return nil, rpc.ErrInvalidConfig
		}
		controller.SetPortHopping(wgextras.HopPlanOf(
			request.From, request.To, request.MinPeriod, request.MaxPeriod, request.SettleFor,
		))
		return struct{}{}, nil
	}))

	server.Handle(rpc.MethodTrafficCover, changing(controller, func(_ *rpc.Conn, params json.RawMessage) (any, error) {
		var request rpc.TrafficCoverParams
		if len(params) > 0 && json.Unmarshal(params, &request) != nil {
			return nil, rpc.ErrInvalidConfig
		}
		controller.SetTrafficCover(tunnel.TrafficCover{
			Plan: wgextras.CoverPlanOf(
				request.Mode, request.MinSize, request.MaxSize,
				request.MinPeriod, request.MaxPeriod, request.QuietFor,
			),
			Targets: addrlist.Parse(request.Targets),
		})
		return struct{}{}, nil
	}))

	// Nothing about the question goes to the log.
	server.Handle(rpc.MethodExplainRoute, decoding(func(_ *rpc.Conn, request rpc.ExplainRouteParams) (any, error) {
		answer, err := controller.ExplainRoute(request.Name, addrlist.Parse(request.Addresses), request.Program)
		if errors.Is(err, tunnel.ErrNoRouteAnswer) {
			return nil, nil
		}
		if err != nil {
			return nil, asFailure(err)
		}
		return answer, nil
	}))

	// The config names a server and its keys, so none of it is logged.
	server.Handle(rpc.MethodReconfigure, changing(controller, func(_ *rpc.Conn, params json.RawMessage) (any, error) {
		var request rpc.StartParams
		if err := json.Unmarshal(params, &request); err != nil || len(request.Config) == 0 {
			return nil, rpc.ErrInvalidConfig
		}
		answer, err := controller.Reconfigure(request.Config)
		if err != nil {
			logging.Printf("reconfigure: %v", err)
		}
		return rpc.ReconfigureResult{
			Applied:      answer.Applied,
			FlowsDropped: answer.FlowsDropped,
			WaitsFor:     string(answer.WaitsFor),
		}, nil
	}))

	server.Handle(rpc.MethodProbeResolver, decoding(func(conn *rpc.Conn, request rpc.ProbeResolverParams) (any, error) {
		address, err := netip.ParseAddr(request.Address)
		if err != nil {
			return nil, rpc.ErrInvalidParams
		}
		answered, err := controller.ProbeResolver(conn.Context(), address, request.Datagram)
		if err != nil {
			logging.Printf("resolver probe: %v", err)
			return rpc.ProbeResolverResult{}, nil
		}
		return rpc.ProbeResolverResult{Answered: &answered}, nil
	}))

	server.Handle(rpc.MethodCheckResolver, decoding(func(conn *rpc.Conn, request rpc.CheckResolverParams) (any, error) {
		address, err := netip.ParseAddr(request.Address)
		if err != nil {
			return nil, rpc.ErrInvalidParams
		}
		verdict, err := controller.CheckResolver(conn.Context(), address, resolverprobe.Transport(request.Transport))
		if err != nil {
			logging.Printf("resolver check: %v", err)
			return rpc.CheckResolverResult{}, nil
		}
		return rpc.CheckResolverResult{Verdict: &verdict}, nil
	}))

	server.Handle(rpc.MethodPortHolder, decoding(func(_ *rpc.Conn, request rpc.PortHolderParams) (any, error) {
		if request.Port < 1 || request.Port > 65535 {
			return nil, rpc.ErrInvalidParams
		}
		holder, found := porthold.Of(uint16(request.Port))
		if !found {
			return rpc.PortHolderResult{}, nil
		}
		return rpc.PortHolderResult{PID: holder.PID, Name: holder.Name}, nil
	}))

	// The name does not reach the log: it is what the person asked about.
	server.Handle(rpc.MethodCompareResolvers, decoding(func(conn *rpc.Conn, request rpc.CompareResolversParams) (any, error) {
		resolver, err := netip.ParseAddr(request.Resolver)
		if err != nil || request.Name == "" {
			return nil, rpc.ErrInvalidParams
		}
		compared, err := controller.CompareResolvers(conn.Context(), request.Name, resolver)
		if err != nil {
			logging.Printf("resolver comparison: %v", err)
			return nil, nil
		}
		return compared, nil
	}))

	server.Handle(rpc.MethodSetNetworkServers, decoding(func(_ *rpc.Conn, request rpc.SetNetworkServersParams) (any, error) {
		return rpc.SetNetworkServersResult{Taken: controller.SetNetworkServers(request.Entries)}, nil
	}))

	// The credentials of a guest go to the port alone, never to the log.
	server.Handle(rpc.MethodProxyGuestAdmit, changing(controller, decoding(func(_ *rpc.Conn, request rpc.ProxyGuestAdmitParams) (any, error) {
		invited := proxyport.Guest{ID: request.ID, User: request.User, Password: request.Password, Local: request.LocalNetwork}
		if request.Seconds > 0 {
			invited.Until = time.Now().Add(time.Duration(request.Seconds) * time.Second)
		}
		if err := controller.AdmitProxyGuest(invited); err != nil {
			logging.Printf("a guest was not let in at the proxy port: %v", err)
			return rpc.ProxyGuestResult{}, nil
		}
		return rpc.ProxyGuestResult{Taken: true}, nil
	})))

	server.Handle(rpc.MethodProxyGuestRevoke, changing(controller, decoding(func(_ *rpc.Conn, request rpc.ProxyGuestRevokeParams) (any, error) {
		return rpc.ProxyGuestResult{Taken: controller.RevokeProxyGuest(request.ID)}, nil
	})))

	server.Handle(rpc.MethodHoldNetworkRules, func(*rpc.Conn, json.RawMessage) (any, error) {
		controller.HoldNetworkRules()
		return struct{}{}, nil
	})

	server.Handle(rpc.MethodForgetServers, changing(controller, decoding(func(_ *rpc.Conn, request rpc.ForgetServersParams) (any, error) {
		if err := controller.ForgetServers(request.ServerIDs); err != nil {
			return nil, asFailure(err)
		}
		return struct{}{}, nil
	})))

	server.Handle(rpc.MethodResolveServer, decoding(func(conn *rpc.Conn, request rpc.ResolveServerParams) (any, error) {
		found, err := route.ResolveServerAhead(conn.Context(), request.Host, request.Resolvers)
		if err != nil {
			return nil, err
		}
		result := rpc.ResolveServerResult{Addresses: make([]string, len(found))}
		for index, address := range found {
			result.Addresses[index] = address.String()
		}
		return result, nil
	}))

	// The documents do not reach the log: each names a server.
	server.Handle(rpc.MethodProbeXray, decoding(func(conn *rpc.Conn, request rpc.ProbeXrayParams) (any, error) {
		documents := make([][]byte, len(request.Documents))
		for index, document := range request.Documents {
			documents[index] = []byte(document)
		}
		answers := tunnel.ProbeXray(
			conn.Context(),
			documents,
			time.Duration(request.Timeout)*time.Millisecond,
			request.AtOnce,
			request.FreezeHost,
		)
		result := rpc.ProbeXrayResult{Answers: make([]rpc.ProbeXrayAnswer, len(answers))}
		for index, answer := range answers {
			result.Answers[index] = rpc.ProbeXrayAnswer{
				Answered:  answer.Answered,
				RoundTrip: answer.RoundTrip.Milliseconds(),
				Unaskable: answer.Unaskable,
				Frozen:    answer.Frozen,
				Silence:   answer.Silence,
			}
		}
		return result, nil
	}))

	// The addresses and the document stay out of the log here too.
	server.Handle(rpc.MethodReachServer, decoding(func(conn *rpc.Conn, request rpc.ReachServerParams) (any, error) {
		reach, err := tunnel.ReachServer(
			conn.Context(),
			request.Doors,
			[]byte(request.Document),
			time.Duration(request.Timeout)*time.Millisecond,
		)
		if err != nil {
			return nil, asFailure(err)
		}
		result := rpc.ReachServerResult{Doors: reach.Doors}
		if greeting := reach.Greeting; greeting.Own != "" {
			result.Greeting = &rpc.ReachGreeting{
				Own:     string(greeting.Own),
				Other:   string(greeting.Other),
				Keyless: string(greeting.Keyless),
			}
		}
		return result, nil
	}))

	// The rejection goes to the client, not the log: the core quotes the document.
	server.Handle(rpc.MethodValidateXray, decoding(func(_ *rpc.Conn, request rpc.ValidateXrayParams) (any, error) {
		rejection, err := tunnel.ValidateXray([]byte(request.Document))
		if err != nil {
			return nil, asFailure(err)
		}
		if rejection == nil {
			return rpc.ValidateXrayResult{}, nil
		}
		return rpc.ValidateXrayResult{Rejection: &rpc.XrayRejection{
			Section: rejection.Section,
			Tag:     rejection.Tag,
			Message: rejection.Message,
		}}, nil
	}))

	server.Handle(rpc.MethodNetworkRules, changing(controller, decoding(func(_ *rpc.Conn, request rpc.NetworkRulesParams) (any, error) {
		controller.SetNetworkRules(netrules.Rules{
			Trusted: request.Trusted,
			Connect: request.Connect,
		})
		return struct{}{}, nil
	})))

	server.Handle(rpc.MethodForget, changing(controller, func(*rpc.Conn, json.RawMessage) (any, error) {
		err := controller.Forget()
		if telegramRelay != nil {
			if relayErr := telegramRelay.Forget(); relayErr != nil {
				err = errors.Join(err, fmt.Errorf("%w: the telegram relay", tunnel.ErrForgetUnsaved))
			}
		}
		if err != nil {
			return nil, asFailure(err)
		}
		return struct{}{}, nil
	}))

	// Stated in full every time. A failed write is owed and logged by the store.
	server.Handle(rpc.MethodTelegramRelay, changing(controller, decoding(func(_ *rpc.Conn, request rpc.TelegramRelayParams) (any, error) {
		if telegramRelay == nil {
			return nil, errNoTelegramRelay
		}
		status, err := telegramRelay.Set(tgrelay.Settings{
			Enabled:   request.Enabled,
			Port:      request.Port,
			User:      request.User,
			Password:  request.Password,
			Endpoints: request.Endpoints,
		})
		if errors.Is(err, tgrelay.ErrInvalid) {
			return nil, rpc.ErrInvalidParams
		}
		return telegramRelayResult(status), nil
	})))

	server.Handle(rpc.MethodProxyAddresses, func(*rpc.Conn, json.RawMessage) (any, error) {
		return rpc.ProxyAddressesResult{Addresses: proxyAddresses(tunnel.ReachableAddresses())}, nil
	})

	server.Handle(rpc.MethodTelegramRelayStatus, func(*rpc.Conn, json.RawMessage) (any, error) {
		if telegramRelay == nil {
			return rpc.TelegramRelayResult{State: tgrelay.StateOff}, nil
		}
		return telegramRelayResult(telegramRelay.Status()), nil
	})

	server.Handle(rpc.MethodTelegramCheck, decoding(func(conn *rpc.Conn, request rpc.TelegramCheckParams) (any, error) {
		if telegramRelay == nil {
			return nil, errNoTelegramRelay
		}
		reaches, err := telegramRelay.Check(conn.Context(), request.Endpoints)
		if errors.Is(err, tgrelay.ErrHeld) {
			return rpc.TelegramCheckResult{Datacenters: []telegram.Reach{}, Held: true}, nil
		}
		if err != nil {
			return nil, asFailure(err)
		}
		return rpc.TelegramCheckResult{Datacenters: reaches}, nil
	}))

	server.Handle(rpc.MethodStatus, func(*rpc.Conn, json.RawMessage) (any, error) {
		return statusOf(controller.Snapshot()), nil
	})

	server.Handle(rpc.MethodLog, func(conn *rpc.Conn, _ json.RawMessage) (any, error) {
		if !owner.reads(conn) {
			return nil, rpc.ErrNotOwner
		}
		return rpc.LogResult{Lines: logLifetime.Lines()}, nil
	})

	// The caller [rpc.MethodLogClear] lets in: a moment already past clears the log.
	server.Handle(rpc.MethodLogUntil, decodingOr(rpc.ErrInvalidParams, func(conn *rpc.Conn, request rpc.LogUntilParams) (any, error) {
		if !owner.reads(conn) {
			return nil, rpc.ErrNotOwner
		}
		if request.UntilMillis < 0 {
			return nil, rpc.ErrInvalidParams
		}
		logLifetime.Set(request.UntilMillis)
		return struct{}{}, nil
	}))

	server.Handle(rpc.MethodLogClear, func(conn *rpc.Conn, _ json.RawMessage) (any, error) {
		if !owner.reads(conn) {
			return nil, rpc.ErrNotOwner
		}
		if logging.Clear() != nil {
			return nil, rpc.ErrLogClearUnsaved
		}
		return struct{}{}, nil
	})

	server.Handle(rpc.MethodDiagnostics, func(conn *rpc.Conn, _ json.RawMessage) (any, error) {
		if !owner.reads(conn) {
			return nil, rpc.ErrNotOwner
		}
		return diagnostics(controller), nil
	})

	server.Handle(rpc.MethodKillSwitch, changing(controller, decoding(func(_ *rpc.Conn, request rpc.KillSwitchParams) (any, error) {
		if err := controller.SetKillSwitch(request.Mode, request.AllowedDNS, request.OnlyApps); err != nil {
			return nil, asFailure(err)
		}
		return struct{}{}, nil
	})))

	server.Handle(rpc.MethodKillSwitchTrial, changing(controller, decoding(func(_ *rpc.Conn, request rpc.KillSwitchTrialParams) (any, error) {
		if !returnsAfterDying() {
			return nil, rpc.ErrTrialRefused
		}
		if err := controller.TryKillSwitch(request.AllowedDNS, request.OnlyApps); err != nil {
			return nil, asFailure(err)
		}
		return struct{}{}, nil
	})))

	server.Handle(rpc.MethodKillSwitchTrialStop, changing(controller, func(*rpc.Conn, json.RawMessage) (any, error) {
		controller.EndKillSwitchTrial()
		return struct{}{}, nil
	}))

	server.Handle(rpc.MethodInvisibility, changing(controller, decoding(func(_ *rpc.Conn, request rpc.InvisibilityParams) (any, error) {
		controller.SetInvisibility(request.Enabled)
		return struct{}{}, nil
	})))

	server.Handle(rpc.MethodLocalPorts, changing(controller, decoding(func(conn *rpc.Conn, request rpc.LocalPortsParams) (any, error) {
		ports.set(conn, request.Ports)
		return struct{}{}, nil
	})))

	server.Handle(rpc.MethodSplitTunnelStatus, func(*rpc.Conn, json.RawMessage) (any, error) {
		status := controller.SplitTunnelStatus()
		var unreached []rpc.SplitUnreached
		for _, adapter := range controller.SplitUnreached() {
			unreached = append(unreached, rpc.SplitUnreached{
				Name:        adapter.Name,
				Description: adapter.Description,
			})
		}
		var folders []rpc.SplitFolder
		for _, folder := range status.Folders {
			folders = append(folders, rpc.SplitFolder{
				Path:      folder.Path,
				Programs:  folder.Programs,
				Truncated: folder.Truncated,
			})
		}
		return rpc.SplitTunnelResult{
			Installed:    status.Installed,
			Active:       status.Active,
			Partial:      status.Partial,
			Reason:       string(status.Reason),
			Returnable:   status.Returnable,
			Tracked:      controller.TrackedApplications(),
			Rejected:     controller.UnappliedApplications(),
			Unreached:    unreached,
			Folders:      folders,
			ProgramLimit: splittunnel.ProgramLimit,
		}, nil
	})

	server.Handle(rpc.MethodSplitTunnelPrograms, func(*rpc.Conn, json.RawMessage) (any, error) {
		programs, err := splittunnel.RunningPrograms()
		if err != nil {
			logging.Printf("split tunnel: the running programs were not listed: %v", err)
			return nil, rpc.SplitTunnelFailure("no_processes")
		}
		rows := make([]rpc.RunningProgram, 0, len(programs))
		for _, program := range programs {
			rows = append(rows, rpc.RunningProgram{
				Path:   program.Path,
				Name:   program.Name,
				System: program.System,
			})
		}
		return rpc.ProgramsResult{Programs: rows}, nil
	})

	server.Handle(rpc.MethodSplitTunnelInstall, changing(controller, func(conn *rpc.Conn, _ json.RawMessage) (any, error) {
		if err := requireElevated(conn); err != nil {
			return nil, err
		}
		if err := controller.InstallSplitTunnel(); err != nil {
			logging.Unexpected(logging.SplitDriverUnavailable,
				"split tunnel: install failed: %v", err)
			return nil, rpc.SplitTunnelFailure(string(controller.SplitTunnelStatus().Reason))
		}
		return struct{}{}, nil
	}))

	server.Handle(rpc.MethodSplitTunnelUninstall, changing(controller, func(conn *rpc.Conn, _ json.RawMessage) (any, error) {
		if err := requireElevated(conn); err != nil {
			return nil, err
		}
		if err := controller.UninstallSplitTunnel(); err != nil {
			logging.Unexpected(logging.SplitDriverUninstalled,
				"split tunnel: uninstall failed: %v", err)
			return nil, rpc.SplitTunnelFailure("uninstall_failed")
		}
		return struct{}{}, nil
	}))

	server.Handle(rpc.MethodSplitTunnelTake, changing(controller, decodingOr(rpc.ErrInvalidParams, func(conn *rpc.Conn, wanted rpc.SplitTunnelTakeParams) (any, error) {
		if err := requireElevated(conn); err != nil {
			return nil, err
		}
		if err := controller.TakeSplitDriver(wanted.Manual); err != nil {
			logging.Unexpected(logging.SplitDriverUntaken,
				"split tunnel: the driver was not taken from the original client: %v", err)
			return nil, rpc.SplitTunnelFailure("take_failed")
		}
		return struct{}{}, nil
	})))

	server.Handle(rpc.MethodSplitTunnelReturn, changing(controller, func(conn *rpc.Conn, _ json.RawMessage) (any, error) {
		if err := requireElevated(conn); err != nil {
			return nil, err
		}
		if err := controller.ReturnSplitDriver(); err != nil {
			logging.Unexpected(logging.SplitDriverUnreturned,
				"split tunnel: the original client was not started again: %v", err)
			return nil, rpc.SplitTunnelFailure("return_failed")
		}
		return struct{}{}, nil
	}))

	// Not elevated: whoever may start a session with its own config already decides routing.
	server.Handle(rpc.MethodGeoStatus, func(*rpc.Conn, json.RawMessage) (any, error) {
		directory, known := geoDirectory()
		if !known {
			return rpc.GeoTablesResult{}, nil
		}
		held, ok := geostore.Held(directory)
		if !ok {
			return rpc.GeoTablesResult{}, nil
		}
		return rpc.GeoTablesResult{Geoip: held.Geoip, Geosite: held.Geosite}, nil
	})

	var geoUploads uploads
	server.Handle(rpc.MethodGeoUploadBegin, decodingOr(rpc.ErrInvalidParams, func(conn *rpc.Conn, request rpc.GeoUploadBeginParams) (any, error) {
		id, err := geoUploads.begin(conn.Context(), request.Size)
		if err != nil {
			logging.Printf("geo: an upload of %d bytes was refused: %v", request.Size, err)
			return nil, uploadFailure(err)
		}
		return rpc.GeoUploadBeginResult{Upload: id}, nil
	}))

	server.Handle(rpc.MethodGeoUploadChunk, decodingOr(rpc.ErrInvalidParams, func(conn *rpc.Conn, request rpc.GeoUploadChunkParams) (any, error) {
		if err := geoUploads.chunk(conn.Context(), request.Upload, request.Offset, request.Data); err != nil {
			return nil, uploadFailure(err)
		}
		return struct{}{}, nil
	}))

	server.Handle(rpc.MethodGeoUploadCommit, decodingOr(rpc.ErrInvalidParams, func(conn *rpc.Conn, request rpc.GeoUploadCommitParams) (any, error) {
		if err := geoUploads.commit(conn.Context(), request.Upload, request.Sha256); err != nil {
			logging.Printf("geo: an upload was not committed: %v", err)
			return nil, uploadFailure(err)
		}
		return struct{}{}, nil
	}))

	server.Handle(rpc.MethodGeoInstall, decodingOr(rpc.ErrInvalidParams, func(conn *rpc.Conn, request rpc.GeoTablesParams) (any, error) {
		tables, release, err := geoUploads.claim(conn.Context(), request.Geoip, request.Geosite)
		if err != nil {
			return nil, uploadFailure(err)
		}
		defer release()
		geoip, geosite := tables[0].Content(), tables[1].Content()
		directory, known := geoDirectory()
		if !known {
			return nil, rpc.ErrGeoTables
		}
		if err := geostore.Install(directory, geoip, geosite); err != nil {
			logging.Printf("geo: the tables were not installed: %v", err)
			return nil, rpc.ErrGeoTables
		}
		logging.Printf("geo: tables installed, %d and %d bytes", len(geoip), len(geosite))
		return struct{}{}, nil
	}))

	server.Handle(rpc.MethodGeoRemove, func(*rpc.Conn, json.RawMessage) (any, error) {
		directory, known := geoDirectory()
		if !known {
			return nil, rpc.ErrGeoTables
		}
		if err := geostore.Remove(directory); err != nil {
			logging.Printf("geo: the tables were not removed: %v", err)
			return nil, rpc.ErrGeoTables
		}
		logging.Printf("geo: tables removed")
		return struct{}{}, nil
	})

	// Not elevated, as the device's tables are not.
	server.Handle(rpc.MethodGeoExtraStatus, func(*rpc.Conn, json.RawMessage) (any, error) {
		result := rpc.GeoExtraTablesResult{Tables: []rpc.GeoExtraTable{}}
		directory, known := geoExtraDirectory()
		if !known {
			return result, nil
		}
		for _, table := range geostore.HeldExtra(directory) {
			result.Tables = append(result.Tables, rpc.GeoExtraTable{Kind: table.Kind, Digest: table.Digest})
		}
		return result, nil
	})

	server.Handle(rpc.MethodGeoExtraInstall, decodingOr(rpc.ErrInvalidParams, func(conn *rpc.Conn, request rpc.GeoExtraInstallParams) (any, error) {
		tables, release, err := geoUploads.claim(conn.Context(), request.Upload)
		if err != nil {
			return nil, uploadFailure(err)
		}
		defer release()
		table := tables[0]
		directory, known := geoExtraDirectory()
		if !known {
			return nil, rpc.ErrGeoTables
		}
		digest, err := geostore.InstallExtra(directory, request.Kind, table)
		if err != nil {
			logging.Printf("geo: a provider's table was not installed: %v", err)
			return nil, rpc.ErrGeoTables
		}
		logging.Printf("geo: a provider's %s table installed, %d bytes", request.Kind, len(table.Content()))
		return rpc.GeoExtraInstallResult{Digest: digest}, nil
	}))

	server.Handle(rpc.MethodGeoExtraRetain, decodingOr(rpc.ErrInvalidParams, func(_ *rpc.Conn, request rpc.GeoExtraRetainParams) (any, error) {
		directory, known := geoExtraDirectory()
		if !known {
			return nil, rpc.ErrGeoTables
		}
		keep, err := controller.ProviderTables()
		if err != nil {
			logging.Printf("geo: the provider tables were left alone, the remembered session would not read: %v", err)
			return nil, rpc.ErrGeoTables
		}
		for _, table := range request.Tables {
			keep = append(keep, geostore.ExtraTable{Kind: table.Kind, Digest: table.Digest})
		}
		if err := geostore.RetainExtra(directory, keep); err != nil {
			logging.Printf("geo: the provider tables were not cleaned up: %v", err)
			return nil, rpc.ErrGeoTables
		}
		return struct{}{}, nil
	}))

	// Not elevated, as a provider's tables are not.
	server.Handle(rpc.MethodRuleListsStatus, func(*rpc.Conn, json.RawMessage) (any, error) {
		result := rpc.RuleListsResult{Digests: []string{}}
		directory, known := ruleListDirectory()
		if !known {
			return result, nil
		}
		result.Digests = append(result.Digests, geostore.HeldRuleLists(directory)...)
		return result, nil
	})

	server.Handle(rpc.MethodRuleListsInstall, decodingOr(rpc.ErrInvalidParams, func(conn *rpc.Conn, request rpc.RuleListInstallParams) (any, error) {
		lists, release, err := geoUploads.claim(conn.Context(), request.Upload)
		if err != nil {
			return nil, uploadFailure(err)
		}
		defer release()
		list := lists[0]
		directory, known := ruleListDirectory()
		if !known {
			return nil, rpc.ErrGeoTables
		}
		digest, err := geostore.InstallRuleList(directory, list)
		if errors.Is(err, rulelist.ErrMalformed) {
			// The reason quotes an entry of the list.
			logging.Printf("rules: a list of %d bytes was refused as malformed", len(list.Content()))
			return nil, rpc.ErrGeoTables
		}
		if err != nil {
			logging.Printf("rules: a list was not installed: %v", err)
			return nil, rpc.ErrGeoTables
		}
		logging.Printf("rules: a list installed, %d bytes", len(list.Content()))
		return rpc.RuleListInstallResult{Digest: digest}, nil
	}))

	server.Handle(rpc.MethodRuleListsRetain, decodingOr(rpc.ErrInvalidParams, func(_ *rpc.Conn, request rpc.RuleListsRetainParams) (any, error) {
		directory, known := ruleListDirectory()
		if !known {
			return nil, rpc.ErrGeoTables
		}
		keep, err := controller.RuleLists()
		if err != nil {
			logging.Printf("rules: the lists were left alone, the remembered session would not read: %v", err)
			return nil, rpc.ErrGeoTables
		}
		if err := geostore.RetainRuleLists(directory, append(keep, request.Digests...)); err != nil {
			logging.Printf("rules: the lists were not cleaned up: %v", err)
			return nil, rpc.ErrGeoTables
		}
		return struct{}{}, nil
	}))

	// Relayed only to the sender's account, as the pipe is open to every signed-in user.
	server.Handle(rpc.MethodReload, func(conn *rpc.Conn, _ json.RawMessage) (any, error) {
		if sender, known := relayFrom(conn, rpc.MethodReload); known {
			server.BroadcastTo(sender, rpc.NotifyReload, struct{}{})
		}
		return struct{}{}, nil
	})
	return background
}

// proxyAddresses is never nil: a machine on no network answers an empty list.
func proxyAddresses(reachable []tunnel.ProxyAddress) []rpc.ProxyAddress {
	addresses := make([]rpc.ProxyAddress, 0, len(reachable))
	for _, network := range reachable {
		addresses = append(addresses, rpc.ProxyAddress{
			Address:   network.Address.String(),
			Transport: string(network.Transport),
		})
	}
	return addresses
}

// proxyGuests keeps nil nil: a port that takes no guests is not one with none.
func proxyGuests(held []proxyport.GuestStatus) []rpc.ProxyGuest {
	if held == nil {
		return nil
	}
	guests := make([]rpc.ProxyGuest, len(held))
	for index, guest := range held {
		guests[index] = rpc.ProxyGuest{ID: guest.ID, LocalNetwork: guest.Local}
		if !guest.Until.IsZero() {
			guests[index].UntilMillis = guest.Until.UnixMilli()
		}
	}
	return guests
}

func telegramRelayResult(status tgrelay.Status) rpc.TelegramRelayResult {
	return rpc.TelegramRelayResult{State: status.State, Port: status.Port, Held: status.Held}
}

func orderOf(params *rpc.OrderParams) tunnel.Order {
	if params == nil {
		return tunnel.Order{}
	}
	return tunnel.Order{Client: params.Client, Seq: params.Seq}
}

// changing refuses a change once the service is going away, and holds the
// teardown back until one let in before is over.
func changing(controller *tunnel.Manager, method rpc.Method) rpc.Method {
	return func(conn *rpc.Conn, params json.RawMessage) (any, error) {
		release, err := controller.Admit()
		if err != nil {
			return nil, err
		}
		defer release()
		return method(conn, params)
	}
}

// relayFrom returns the sender's SID. An unidentified sender reaches nobody.
func relayFrom(conn *rpc.Conn, method string) (string, bool) {
	sid, err := pipe.User(conn.Stream())
	if err != nil {
		logging.Printf("%s: the sender could not be identified: %v", method, err)
		return "", false
	}
	return sid, true
}

// callerOf is relayFrom where an answer is optional: an unnamed subscriber
// hears tunnel events but takes part in no relay.
func callerOf(conn *rpc.Conn) string {
	sid, _ := relayFrom(conn, "subscribe")
	return sid
}

// owner is the account that last started a tunnel. The log and the diagnostics
// name its servers, so another account reads them only elevated. Kept on disk,
// as a session raised after a restart is still that account's.
var owner sessionOwner

var logLifetime loglife.Keeper

// resumed is a wake from sleep, which the timers of the service slept through.
func resumed(controller *tunnel.Manager) {
	logLifetime.Check()
	controller.Resumed()
}

// telegramRelay is nil where the service has no data directory to keep it in.
var telegramRelay *tgrelay.Host

var errNoTelegramRelay = errors.New("the telegram relay has nowhere to be kept")

type sessionOwner struct {
	mutex sync.Mutex
	sid   string
	// accepted is the position of the start that named [sid]. An earlier one answering late changes nothing.
	accepted int
	// unread marks an owner a previous run wrote that would not read yet, so only an elevated caller reads.
	unread bool
	path   string

	// changing keeps the owner in force and the one written down the same.
	changing sync.Mutex
	writes   jsonstore.OwedWrite
	// reread, when set, stands in for the paced retries of a failed read.
	reread func(read func() (done bool))
}

type ownerRecord struct {
	SID string `json:"sid"`
}

// load reads the owner a previous run wrote to [path] and writes there from now
// on. A failed read is retried until it succeeds or an owner is taken.
func (o *sessionOwner) load(path string) {
	o.mutex.Lock()
	o.path = path
	o.unread = true
	o.writes.What = "the owner of the session"
	o.mutex.Unlock()
	const unread = "the owner of the session could not be read, only an elevated caller reads the log"
	jsonstore.Recall(path, unread, o.reread, func(recorded ownerRecord) {
		o.mutex.Lock()
		defer o.mutex.Unlock()
		if o.unread {
			o.sid = recorded.SID
			o.unread = false
		}
	})
}

// take hands the session to [sid] for the start the manager let through as
// [accepted]. Zero is a start a stop overtook, which changes nothing.
func (o *sessionOwner) take(sid string, accepted int) {
	if sid == "" || accepted == 0 {
		return
	}
	o.changing.Lock()
	defer o.changing.Unlock()
	o.mutex.Lock()
	if accepted < o.accepted {
		o.mutex.Unlock()
		return
	}
	o.accepted = accepted
	if o.sid == sid && !o.unread {
		o.mutex.Unlock()
		return
	}
	o.sid = sid
	o.unread = false
	path := o.path
	o.mutex.Unlock()
	if path == "" {
		return
	}
	// A failed write is owed and logged by the store.
	_ = o.writes.Put(func() error { return jsonstore.Save(path, ownerRecord{SID: sid}) })
}

// settle writes down an owner a failed write still owes, as nothing retries it once the service is gone.
func (o *sessionOwner) settle() {
	if err := o.writes.Settle(); err != nil {
		logging.Printf("%s: still not written down as the service closes: %v", o.writes.What, err)
	}
}

func (o *sessionOwner) reads(conn *rpc.Conn) bool {
	o.mutex.Lock()
	sid, unread := o.sid, o.unread
	o.mutex.Unlock()
	if !unread && (sid == "" || callerOf(conn) == sid) {
		return true
	}
	elevated, err := pipe.Elevated(conn.Stream())
	return err == nil && elevated
}

// requireElevatedFor is the caller check a method makes that changes what is
// installed on the machine.
func requireElevatedFor(conn *rpc.Conn, what string) error {
	elevated, err := pipe.Elevated(conn.Stream())
	switch {
	case err != nil:
		logging.Printf("%s: the caller could not be identified: %v", what, err)
		return err
	case !elevated:
		logging.Printf("%s: the caller is not elevated", what)
		return errors.New("not elevated")
	default:
		return nil
	}
}

// requireElevated guards the driver: the pipe is open to every interactive user,
// and the elevated caller is `verqis-service split-tunnel`, started behind UAC.
func requireElevated(conn *rpc.Conn) error {
	if requireElevatedFor(conn, "split tunnel") == nil {
		return nil
	}
	return rpc.SplitTunnelFailure(string(splittunnel.ReasonNotElevated))
}

// shutdown waits out the clearing after the start and the changes already let
// in, as cut short either would act on what comes down after it.
func shutdown(controller *tunnel.Manager, plan stopPlan) {
	// Or the watch would start after it was stopped.
	controller.AwaitCleared()
	plan.stageDone()
	// Before anything comes down, or a late start would put it back.
	controller.Close()
	owner.settle()
	plan.stageDone()
	if telegramRelay != nil {
		if err := telegramRelay.Settle(); err != nil {
			logging.Printf("the telegram relay: still not written down as the service closes: %v", err)
		}
	}
	// Before anything of the network comes down: a pass under way acts on it.
	controller.StopNetworkWatch()
	// Before the filters go, as ending a pause would reinstall them.
	controller.CancelPause()
	dpiChanging.close()
	controller.StopDpi()
	// Removes the soft set. The strict one is persistent and survives.
	controller.StopKillSwitch()
	controller.ReleaseNameRouting()
	controller.ReleaseSplitTunnel()
	// Not Stop: a reboot or crash restart is meant to bring this session back.
	controller.StopForShutdown()
	plan.stageDone()
	comeDown(controller, plan)
}

// inTime leaves [takeDown] behind once the stop is over: a call into the filtering
// engine or a driver may never return, and the service would stay in STOP_PENDING until a reboot.
func inTime(plan stopPlan, takeDown func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		takeDown()
	}()
	timer := time.NewTimer(plan.left() + stopSlack)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		logging.WriteStacks(logging.ServiceUnstoppable, "the service did not come down in time and ends as it is")
	}
}

type downing interface {
	WaitForDisconnected(timeout time.Duration) bool
	Reset()
}

// comeDown leaves the clearing of a tunnel that would not come down to the
// next start once the stop is over: the reset there takes the same away.
func comeDown(session downing, plan stopPlan) {
	if session.WaitForDisconnected(plan.left() - resetGrace) {
		return
	}
	plan.stageDone()
	logging.Printf("the tunnel did not come down before shutdown")
	cleared := make(chan struct{})
	go func() {
		defer close(cleared)
		session.Reset()
	}()
	timer := time.NewTimer(max(plan.left(), resetGrace))
	defer timer.Stop()
	select {
	case <-cleared:
		plan.stageDone()
	case <-timer.C:
		logging.Printf("the tunnel was not cleared before shutdown, the next start clears it")
	}
}

// Rounded up, so a pause that holds never reads as none.
func pauseLeftMillis(left time.Duration) int64 {
	return int64((left + time.Millisecond - 1) / time.Millisecond)
}

// Zero means no handshake yet, as time.Time{}.Unix() would put year 1 on the wire.
func handshakeSeconds(handshake time.Time) int64 {
	if handshake.IsZero() {
		return 0
	}
	return handshake.Unix()
}

func statusOf(snapshot tunnel.Snapshot) rpc.StatusResult {
	status := rpc.StatusResult{
		State:               string(snapshot.State),
		ConnectedForMilli:   snapshot.ConnectedFor.Milliseconds(),
		DNSGuard:            string(snapshot.DNSGuard),
		NameRouting:         string(snapshot.NameRouting),
		RoutesOwed:          snapshot.RoutesOwed,
		Resolver:            string(snapshot.Resolver),
		Settling:            snapshot.Settling,
		KillSwitch:          string(snapshot.KillSwitch),
		KillSwitchShortfall: string(snapshot.KillSwitchShortfall),
		KillSwitchPrograms:  snapshot.KillSwitchPrograms,
		Invisibility:        string(snapshot.Invisibility),
		AppBlock:            string(snapshot.AppBlock),
		AppBlockNamed:       snapshot.AppBlockNamed,
		AppBlockAsked:       snapshot.AppBlockAsked,
		Network:             string(snapshot.Network),
		PauseLeftMillis:     pauseLeftMillis(snapshot.PauseLeft),
		KillSwitchLifted:    snapshot.KillSwitchLifted,
		DownByRule:          snapshot.DownByRule,
		DownForPortal:       snapshot.DownForPortal,
		StopAsked:           snapshot.StopAsked,
		Stops:               snapshot.Stops,
		Unsaved:             snapshot.Unsaved,
		Unanswered:          snapshot.Unanswered,
		Starved:             snapshot.Starved,
		ForeignTunnels:      foreignTunnelsOf(snapshot.ForeignTunnels),
		DpiEngine:           string(snapshot.DpiEngine),

		KillSwitchTrialLeftMillis: pauseLeftMillis(snapshot.KillSwitchTrialLeft),

		RetryLeftMillis: pauseLeftMillis(snapshot.RetryLeft),
		RetryWaitMillis: pauseLeftMillis(snapshot.RetryWait),
		NetworkHeld:     snapshot.NetworkHeld,
	}
	if snapshot.CurrentNetwork.Known() {
		current := snapshot.CurrentNetwork
		status.CurrentNetwork = &current
	}
	if snapshot.Proxy.Running() {
		proxy := rpc.ProxyStatus{
			Listening: snapshot.Proxy.Listening.String(),
			Shared:    snapshot.Proxy.Shared,
		}
		proxy.Addresses = proxyAddresses(snapshot.Proxy.Reachable)
		if len(proxy.Addresses) > 0 {
			proxy.Reachable = proxy.Addresses[0].Address
		}
		if clients := snapshot.Proxy.Clients; clients >= 0 {
			proxy.Clients = &clients
		}
		proxy.Guests = proxyGuests(snapshot.Proxy.Guests)
		status.Proxy = &proxy
	}
	if session := snapshot.Session; session.Known() {
		status.Session = &rpc.SessionStatus{
			ServerID:      session.ServerID,
			Container:     session.Container,
			Description:   session.Description,
			Protocol:      session.Protocol,
			NameIsAddress: session.NameIsAddress,
			IPv6:          session.IPv6,
			BaseServerID:  session.Base.ServerID,
			BaseContainer: session.Base.Container,

			MovedByNetwork: session.MovedByNetwork,

			Terms: json.RawMessage(session.Terms),
		}
		if resolver := session.Resolver; resolver.Known() {
			status.Session.Resolver = &rpc.SessionResolver{
				Address:   resolver.Address,
				Transport: resolver.Transport,
				SystemDNS: resolver.SystemDNS,
			}
		}
	}
	status.ConfigDigest = snapshot.Session.ConfigDigest
	if snapshot.Entry.IsValid() {
		status.Entry = snapshot.Entry.String()
	}
	for _, unreachable := range snapshot.UnreachableGateways {
		status.UnreachableGateways = append(status.UnreachableGateways, rpc.LocalNetworkRoute{
			Network: unreachable.Network.String(),
			Gateway: unreachable.Gateway.String(),
		})
	}
	return status
}

func asFailure(err error) error {
	switch {
	case errors.Is(err, tunnel.ErrInvalidConfig):
		return rpc.ErrInvalidConfig
	case errors.Is(err, tunnel.ErrAlreadyRunning):
		return rpc.ErrAlreadyRunning
	case errors.Is(err, tunnel.ErrAdapterBlocked):
		return rpc.ErrAdapterBlocked
	case errors.Is(err, tunnel.ErrAdapterServiceOff):
		return rpc.ErrAdapterServiceOff
	case errors.Is(err, tunnel.ErrAdapterFailed):
		return rpc.ErrAdapterFailed
	case errors.Is(err, tunnel.ErrRoutingConflict):
		return rpc.ErrRoutingConflict
	case errors.Is(err, tunnel.ErrNothingToPause):
		return rpc.ErrNothingToPause
	case errors.Is(err, tunnel.ErrProxyRefused):
		return rpc.ErrProxyRefused
	case errors.Is(err, tunnel.ErrHandshakeTimeout):
		return rpc.ErrHandshakeTimeout
	case errors.Is(err, tunnel.ErrServerUnresolved):
		return rpc.ErrServerUnresolved
	case errors.Is(err, tunnel.ErrPortUnavailable):
		return rpc.ErrPortUnavailable
	case errors.Is(err, tunnel.ErrSplitTunnel):
		return rpc.ErrSplitTunnelFailed
	case errors.Is(err, tunnel.ErrKillSwitchUnsaved):
		return rpc.ErrKillSwitchUnsaved
	case errors.Is(err, tunnel.ErrTrialRefused):
		return rpc.ErrTrialRefused
	case errors.Is(err, tunnel.ErrForgetUnsaved):
		return rpc.ErrForgetUnsaved
	default:
		return rpc.ErrStartFailed
	}
}

func reasonOf(failure error) string {
	var typed *rpc.Failure
	if errors.As(asFailure(failure), &typed) {
		return typed.Reason
	}
	return rpc.ErrStartFailed.Reason
}

// decoding hands [method] its params read, and treats unreadable ones as an invalid config.
func decoding[T any](method func(*rpc.Conn, T) (any, error)) rpc.Method {
	return decodingOr(rpc.ErrInvalidConfig, method)
}

// decodingOr is [decoding] that answers unreadable params with [refusal].
func decodingOr[T any](refusal error, method func(*rpc.Conn, T) (any, error)) rpc.Method {
	return func(conn *rpc.Conn, params json.RawMessage) (any, error) {
		var request T
		if err := json.Unmarshal(params, &request); err != nil {
			return nil, refusal
		}
		return method(conn, request)
	}
}

// geoDirectory, geoExtraDirectory and ruleListDirectory are variables so a
// test can put the tables in a directory of its own.
var geoDirectory = func() (string, bool) {
	directory, err := geostore.Directory()
	if err != nil {
		logging.Printf("geo: the table directory is unknown: %v", err)
		return "", false
	}
	return directory, true
}

var ruleListDirectory = func() (string, bool) {
	directory, err := geostore.RuleListDirectory()
	if err != nil {
		logging.Printf("rules: the list directory is unknown: %v", err)
		return "", false
	}
	return directory, true
}

var geoExtraDirectory = func() (string, bool) {
	directory, err := geostore.ExtraDirectory()
	if err != nil {
		logging.Printf("geo: the provider table directory is unknown: %v", err)
		return "", false
	}
	return directory, true
}

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}
