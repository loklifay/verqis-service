// Package rpc carries the contract between the client and the service:
// line-delimited JSON-RPC 2.0, one message per line, UTF-8.
package rpc

import (
	"encoding/json"

	"verqis-service/internal/netid"
	"verqis-service/internal/netrules"
	"verqis-service/internal/zapret"
	"verqis.local/netkit/resolverprobe"
	"verqis.local/netkit/telegram"
)

// ProtocolVersion must equal the client's ServiceProtocol.version. Which side is
// ahead only words the client's banner.
const ProtocolVersion = 1

const (
	MethodVersion   = "version"
	MethodSubscribe = "subscribe"
	MethodStart     = "tunnel.start"
	MethodStop      = "tunnel.stop"
	MethodStatus    = "tunnel.status"
	MethodLog       = "service.log"
	MethodLogClear  = "service.log.clear"

	// MethodLogUntil states when the lines written so far go past their lifetime:
	// the service wipes them then, with no window there to clear them.
	MethodLogUntil = "service.log.until"

	// MethodSubscriptionStatistics changes what a subscription wants from
	// another connection: the subscribed one is being read.
	MethodSubscriptionStatistics = "subscription.statistics"

	// MethodForget drops what the service keeps for the client: a reset of the
	// client asks before it deletes its own data.
	MethodForget      = "service.forget"
	MethodDiagnostics = "service.diagnostics"

	// MethodReload relays that the documents on disk changed. The service is the
	// one bus the window and the console binary share.
	MethodReload     = "client.reload"
	MethodKillSwitch = "killswitch.set"

	// MethodKillSwitchTrial blocks as the strict mode does for a minute and a half
	// and returns to off unless the mode is chosen meanwhile.
	MethodKillSwitchTrial     = "killswitch.trial"
	MethodKillSwitchTrialStop = "killswitch.trial.stop"

	// MethodInvisibility refuses what the local network opens toward the machine
	// while a session's adapter is up. MethodLocalPorts names the TCP ports the
	// client opened to that network on purpose, which stay reachable.
	MethodInvisibility = "invisibility.set"
	MethodLocalPorts   = "invisibility.ports"

	MethodPause       = "tunnel.pause"
	MethodPauseResume = "tunnel.pause.resume"

	MethodPortHopping = "tunnel.hopping.set"

	MethodTrafficCover = "tunnel.cover.set"

	MethodNetworkRules = "networks.set"

	MethodSplitTunnelStatus    = "splittunnel.status"
	MethodSplitTunnelInstall   = "splittunnel.install"
	MethodSplitTunnelUninstall = "splittunnel.uninstall"

	// MethodSplitTunnelTake stops the original client for its driver, and
	// MethodSplitTunnelReturn starts it again as it was.
	MethodSplitTunnelTake   = "splittunnel.take"
	MethodSplitTunnelReturn = "splittunnel.return"

	// MethodSplitTunnelPrograms lists running programs, which the SYSTEM service
	// can see and the application cannot.
	MethodSplitTunnelPrograms = "splittunnel.programs"

	// MethodAppTraffic counts only while asked, on Windows and Linux.
	MethodAppTraffic = "traffic.apps"

	MethodGeoStatus  = "geo.status"
	MethodGeoInstall = "geo.install"
	MethodGeoRemove  = "geo.remove"

	// A table goes over in pieces: begin reserves its size, chunks follow in
	// order, and commit checks the SHA-256 of the whole. The install that takes
	// it is sent on the same connection.
	MethodGeoUploadBegin  = "geo.upload.begin"
	MethodGeoUploadChunk  = "geo.upload.chunk"
	MethodGeoUploadCommit = "geo.upload.commit"

	// The tables a subscription provider's rule set brings, each named by the
	// SHA-256 of its bytes. Retain keeps those listed and what the session uses.
	MethodGeoExtraStatus  = "geo.extra.status"
	MethodGeoExtraInstall = "geo.extra.install"
	MethodGeoExtraRetain  = "geo.extra.retain"

	// The names and zones of the rule lists a `list` rule names by the SHA-256
	// of the file, uploaded as a table is. Retain keeps those listed and what the session uses.
	MethodRuleListsStatus  = "rules.lists.status"
	MethodRuleListsInstall = "rules.lists.install"
	MethodRuleListsRetain  = "rules.lists.retain"

	// MethodExplainRoute asks the live engine where a flow goes, null where none
	// can say.
	MethodExplainRoute = "route.explain"

	// MethodProbeResolver asks one resolver through the live session, with an
	// empty answer where the session cannot ask.
	MethodProbeResolver = "resolver.probe"

	// MethodCheckResolver says at which stage a resolver fails over a transport,
	// with an empty answer where the session cannot ask.
	MethodCheckResolver = "resolver.check"

	// MethodPortHolder names the program listening on a local TCP port, an empty
	// answer where none can be named.
	MethodPortHolder = "port.holder"

	// MethodCompareResolvers asks the session's resolver through the tunnel and
	// the network's past it about one name, null where the session cannot ask.
	MethodCompareResolvers = "resolver.compare"

	// MethodReconfigure hands the live session a config, taken whole or not at
	// all.
	MethodReconfigure = "tunnel.reconfigure"

	// The next three take a connection of their own: calls on one are answered
	// in turn, and these take seconds.
	MethodProbeXray = "xray.probe"

	// MethodResolveServer finds the server's addresses as a session would,
	// encrypted resolvers first, for the client's own look before it connects.
	MethodResolveServer = "server.resolve"

	// MethodReachServer says how far a connection to the server gets, for a
	// tunnel that did not come up. It takes a connection of its own.
	MethodReachServer = "server.reach"

	// MethodHoldNetworkRules is a hand on the tunnel: no network rule acts on
	// it until the machine stands on another network.
	MethodHoldNetworkRules = "network.hold"

	// MethodForgetServers drops the session kept to raise a tunnel without the
	// client when it leads to a server the client deleted.
	MethodForgetServers = "tunnel.forgetServers"

	// MethodSetNetworkServers replaces the servers of networks under a live
	// session, as the config carries them.
	MethodSetNetworkServers = "network.servers"

	MethodValidateXray = "xray.validate"

	MethodUpdateInstall = "update.install"

	// The component of the Windows DPI bypass. Installing and removing it load
	// and unload a kernel driver, so both demand an elevated caller. The probe
	// takes a connection of its own.
	MethodDpiStatus    = "dpi.status"
	MethodDpiInstall   = "dpi.install"
	MethodDpiRemove    = "dpi.remove"
	MethodDpiProbe     = "dpi.probe"
	MethodDpiProbeStop = "dpi.probe.stop"
	MethodDpiProbeQUIC = "dpi.probe.quic"

	// The Telegram relay of the desktop: a SOCKS5 port on loopback the service
	// keeps with or without a session. The check takes a connection of its own.
	MethodTelegramRelay       = "telegram.relay.set"
	MethodTelegramRelayStatus = "telegram.relay.status"
	MethodTelegramCheck       = "telegram.check"

	// Where a shared proxy port would be heard, asked before any session
	// raises one.
	MethodProxyAddresses = "proxy.addresses"

	// An invitation to the shared port of the live session, and its end. The
	// status lists those in force where the port takes them.
	MethodProxyGuestAdmit  = "proxy.guest.admit"
	MethodProxyGuestRevoke = "proxy.guest.revoke"
)

const (
	NotifyState      = "tunnel.state"
	NotifyStatistics = "tunnel.statistics"
	NotifyError      = "tunnel.error"
	NotifyReload     = "client.reload"

	// NotifyDpi follows every try to install, upgrade or remove the DPI component,
	// a failed one too. It carries nothing, the state is asked by [MethodDpiStatus].
	NotifyDpi = "dpi.changed"
)

// JSON-RPC 2.0 codes.
const (
	CodeParse          = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternal       = -32603
)

// Application codes. The client maps each to its own failure and text.
const (
	CodeInvalidConfig  = 1
	CodeAlreadyRunning = 2
	CodeAdapterFailed  = 3
	CodeStartFailed    = 4

	// CodeSplitTunnel carries the reason the driver is unusable beside it.
	CodeSplitTunnel = 5

	// CodeNothingToPause: no session is up, raising or failed, so a pause would
	// have nothing to return to.
	CodeNothingToPause = 6

	// CodeProxyRefused: a proxy session holds no tunnel for the kill switch to
	// permit.
	CodeProxyRefused = 7

	// CodeHandshakeTimeout is only ever a notification, the start has returned
	// by then.
	CodeHandshakeTimeout = 8

	CodeGeoTables = 9

	// CodePortUnavailable: the proxy port is held by another program or reserved.
	CodePortUnavailable = 10

	// A release that was not installed, the word beside it says why.
	CodeUpdate = 11

	// CodeDpiEngine carries why the DPI bypass component could not be had.
	CodeDpiEngine = 12

	// CodeNotOwner: what the service read about a session is withheld from an
	// account that did not start it.
	CodeNotOwner = 13

	CodeAppTraffic = 14

	// CodeKillSwitchUnsaved: the mode is in force, but the next boot restores
	// the one written before it.
	CodeKillSwitchUnsaved = 15

	// CodeServerUnresolved: the server's name resolved neither through the
	// encrypted resolvers nor through the network.
	CodeServerUnresolved = 16

	// CodeLogClearUnsaved: the log reads as cleared, but a restart may bring the
	// lines back or the aliases may still link them to what follows.
	CodeLogClearUnsaved = 17

	// CodeForgetUnsaved: a forget left documents to be cleared by a retry, which
	// a restart before it would read back.
	CodeForgetUnsaved = 18

	// CodeRoutingConflict: another program holds the routing tables or rule
	// priorities the tunnel lays its own in.
	CodeRoutingConflict = 19

	// CodeTrialRefused: a mode, a port session or another trial stands in the way.
	CodeTrialRefused = 20

	// CodeAdapterBlocked: a Windows policy forbids installing devices, the adapter among them.
	CodeAdapterBlocked = 21

	// CodeAdapterServiceOff: the Network Setup Service, which finishes an adapter, is disabled.
	CodeAdapterServiceOff = 22
)

type Request struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Notification is a [Request] without an id, numbered across the service's
// connections: a window between two subscriptions hears a broadcast on both
// and keeps it once by [Seq].
type Notification struct {
	Version string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
	Seq     uint64          `json:"seq"`
}

type Response struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

type Error struct {
	Code    int        `json:"code"`
	Message string     `json:"message"`
	Data    *ErrorData `json:"data,omitempty"`
}

type ErrorData struct {
	Reason string `json:"reason"`
}

// Failure is what reaches the client as a JSON-RPC error. Any other error becomes
// CodeInternal, so its text, which may quote the config, does not leak.
type Failure struct {
	Code   int
	Reason string
}

func (f *Failure) Error() string { return f.Reason }

var (
	// ErrInvalidParams is the one standard JSON-RPC code a method answers with
	// itself.
	ErrInvalidParams = &Failure{CodeInvalidParams, "invalid_params"}

	ErrInvalidConfig  = &Failure{CodeInvalidConfig, "invalid_config"}
	ErrAlreadyRunning = &Failure{CodeAlreadyRunning, "already_running"}
	ErrAdapterFailed  = &Failure{CodeAdapterFailed, "adapter_failed"}

	ErrAdapterBlocked    = &Failure{CodeAdapterBlocked, "adapter_blocked"}
	ErrAdapterServiceOff = &Failure{CodeAdapterServiceOff, "adapter_service_off"}

	ErrRoutingConflict = &Failure{CodeRoutingConflict, "routing_conflict"}
	ErrStartFailed     = &Failure{CodeStartFailed, "start_failed"}
	ErrNothingToPause  = &Failure{CodeNothingToPause, "nothing_to_pause"}
	ErrProxyRefused    = &Failure{CodeProxyRefused, "proxy_refused"}

	ErrHandshakeTimeout = &Failure{CodeHandshakeTimeout, "handshake_timeout"}

	ErrServerUnresolved = &Failure{CodeServerUnresolved, "server_unresolved"}

	ErrGeoTables = &Failure{CodeGeoTables, "geo_tables"}

	ErrPortUnavailable = &Failure{CodePortUnavailable, "port_unavailable"}

	ErrNotOwner = &Failure{CodeNotOwner, "not_owner"}

	// ErrSplitTunnelFailed is a session the driver failed under, not a driver
	// that was unusable before the session was asked for.
	ErrSplitTunnelFailed = &Failure{CodeSplitTunnel, "split_tunnel_failed"}

	ErrKillSwitchUnsaved = &Failure{CodeKillSwitchUnsaved, "kill_switch_unsaved"}

	ErrLogClearUnsaved = &Failure{CodeLogClearUnsaved, "log_clear_unsaved"}

	ErrForgetUnsaved = &Failure{CodeForgetUnsaved, "forget_unsaved"}

	ErrTrialRefused = &Failure{CodeTrialRefused, "trial_refused"}
)

func UpdateFailure(reason string) *Failure {
	return &Failure{CodeUpdate, reason}
}

// DpiFailure names why the DPI bypass component was not installed, removed or
// asked: `not_elevated`, `unsupported`, `download_failed`, `digest_mismatch`,
// `blocked`, `remove_failed`, `not_installed`, `busy`, `no_interface`, `unresolved`.
func DpiFailure(reason string) *Failure {
	return &Failure{CodeDpiEngine, reason}
}

// ErrAppTraffic: the trace that counts bytes by program would not start.
var ErrAppTraffic = &Failure{CodeAppTraffic, "app_traffic"}

// SplitTunnelFailure carries one of the service's reason words, never a Windows
// message, which could quote a path.
func SplitTunnelFailure(reason string) *Failure {
	return &Failure{CodeSplitTunnel, reason}
}

type VersionResult struct {
	Protocol int    `json:"protocol"`
	Service  string `json:"service"`
	// Platform is the key of the release assets this service installs, absent
	// where it installs none.
	Platform string `json:"platform,omitempty"`
	// DNSRecords says the resolver answers the names of `dnsRecords` itself. A
	// service without it drops the key in silence.
	DNSRecords bool `json:"dnsRecords,omitempty"`
	// Categories says a WireGuard-family session matches `geosite` rules. A service without it
	// drops them in silence.
	Categories bool `json:"categories,omitempty"`
	// NetworkResolver says a resolver rule may name the network's own resolver. A service
	// without it drops such a rule in silence.
	NetworkResolver bool `json:"networkResolver,omitempty"`
	// QUICCheck says MethodCheckResolver has a client for "quic". A service
	// without it answers such a check as a session that cannot ask.
	QUICCheck bool `json:"quicCheck,omitempty"`
	// KillSwitchTrial says MethodKillSwitchTrial is answered, as it is only where
	// a service that dies comes back by itself to take the block off.
	KillSwitchTrial bool `json:"killSwitchTrial,omitempty"`
}

// StatusResult answers MethodStatus and rides NotifyState.
type StatusResult struct {
	State             string `json:"state"`
	ConnectedForMilli int64  `json:"connectedForMillis"`

	// DNSGuard is `active` or `failed` while the tunnel owns its routes and the DNS
	// filters were attempted, absent otherwise.
	DNSGuard string `json:"dnsGuard,omitempty"`

	// NameRouting is `active` or `failed` once name routing was attempted,
	// absent when there was nothing to raise.
	NameRouting string `json:"nameRouting,omitempty"`

	// RoutesOwed beside a failed NameRouting: part of the route set did not go
	// in and the service lays it again by itself.
	RoutesOwed bool `json:"routesOwed,omitempty"`

	// Resolver is `active`, `no_local_resolver` or `failed`, absent when nothing
	// asked for one. `no_local_resolver` means the network offered no resolver, so
	// names meant to bypass the tunnel are asked inside it.
	Resolver string `json:"resolver,omitempty"`

	// Settling is a session still laying its routes and resolver. A name asked
	// meanwhile fails though the state may read connected.
	Settling bool `json:"settling,omitempty"`

	// KillSwitch is `off`, `blocking`, `tunnel`, `waiting`, `failed`, `orphaned`,
	// `kept` or `switched_off`.
	KillSwitch string `json:"killSwitch,omitempty"`

	// KillSwitchShortfall is what a blocking strict set does not keep: `boot`, no
	// filters until BFE starts, or `service`, the set goes with the service.
	KillSwitchShortfall string `json:"killSwitchShortfall,omitempty"`

	// KillSwitchPrograms counts the chosen programs the set in place holds,
	// absent where it holds the whole machine. Never their paths, which every
	// client is sent.
	KillSwitchPrograms int `json:"killSwitchPrograms,omitempty"`

	// Invisibility is `active` or `failed` while asked for and a session's
	// adapter is up, absent otherwise.
	Invisibility string `json:"invisibility,omitempty"`

	// AppBlock is `active`, `failed` or `unsupported` while a session's adapter
	// is up and `blockedApps` names a program, absent otherwise. `unsupported`
	// is Linux without cgroup v2 or BPF.
	AppBlock string `json:"appBlock,omitempty"`

	// AppBlockAsked beside an `active` AppBlock: the set left out programs it
	// could not name and holds AppBlockNamed of them, absent at zero. The service
	// tries the rest again. Both absent while every program is named.
	AppBlockNamed int `json:"appBlockNamed,omitempty"`
	AppBlockAsked int `json:"appBlockAsked,omitempty"`

	// Network is `validated`, `unvalidated` or `portal`, answered with or without a
	// tunnel. Absent reads as go ahead.
	Network string `json:"network,omitempty"`

	// PauseLeftMillis is what remains of a pause, rounded up, zero while none
	// runs: a moment would move with the wall clock, while the timer does not.
	// Kept beside State: for everything else a pause is `disconnected`.
	PauseLeftMillis int64 `json:"pauseLeftMillis,omitempty"`

	// KillSwitchLifted is whether the chosen mode is off until the next start
	// or stop.
	KillSwitchLifted bool `json:"killSwitchLifted,omitempty"`

	// KillSwitchTrialLeftMillis is what remains of a trial of the strict mode, as PauseLeftMillis.
	KillSwitchTrialLeftMillis int64 `json:"killSwitchTrialLeftMillis,omitempty"`

	// RetryLeftMillis is what remains until the service raises a tunnel that is down or waiting again, as
	// PauseLeftMillis, out of RetryWaitMillis. Both zero while no try is timed.
	RetryLeftMillis int64 `json:"retryLeftMillis,omitempty"`
	RetryWaitMillis int64 `json:"retryWaitMillis,omitempty"`

	// NetworkHeld is whether the soft kill switch keeps the network closed after a session that broke.
	// A stop opens it.
	NetworkHeld bool `json:"networkHeld,omitempty"`

	// CurrentNetwork is the network under any tunnel, in the Android channel's
	// shape, absent when nothing answered.
	CurrentNetwork *netid.Network `json:"currentNetwork,omitempty"`

	// DownByRule is whether a network rule holds the tunnel down, spelled as on
	// Android.
	DownByRule bool `json:"downByRule,omitempty"`

	DownForPortal bool `json:"downForPortal,omitempty"`

	// StopAsked is a `disconnected` that a `tunnel.stop` caused, from whichever
	// client, spelled as on Android.
	StopAsked bool `json:"stopAsked,omitempty"`

	// Stops counts the stops asked for since the service started, an interim
	// one apart, so a client about to raise a session it lowered itself can
	// tell that somebody stopped it meanwhile.
	Stops uint64 `json:"stops,omitempty"`

	// Unsaved names the documents in force that the service could not write
	// down after retrying: `networkRules`, `invisibility`, `session`.
	Unsaved []string `json:"unsaved,omitempty"`

	// Unanswered is a session the service raised again for its silence and
	// still heard nothing back from, spelled as on Android.
	Unanswered bool `json:"unanswered,omitempty"`

	// Starved is an XRay session whose server answers in scraps, while the
	// judgment holds, spelled as on Android.
	Starved bool `json:"starved,omitempty"`

	// Proxy is set only for a session that is a port rather than an adapter.
	Proxy *ProxyStatus `json:"proxy,omitempty"`

	// ForeignTunnels are other tunnels whose routes take the session's traffic,
	// read at every state.
	ForeignTunnels []ForeignTunnel `json:"foreignTunnels,omitempty"`

	// DpiEngine is winws2 beside the session: `starting`, `running`, `failed`,
	// `blocked`, `absent` or `unsupported`, absent while the session asks for
	// no bypass.
	DpiEngine string `json:"dpiEngine,omitempty"`

	// Session names what the running config says it is, absent while
	// disconnected.
	Session *SessionStatus `json:"session,omitempty"`

	// Entry is the server address the session leaves the machine for, the one
	// destination past the tunnel, absent before the session reached one.
	Entry string `json:"entry,omitempty"`

	// ConfigDigest is the client's digest of the settings the running config was
	// built from, spelled as on Android, absent while disconnected.
	ConfigDigest string `json:"configDigest,omitempty"`

	// UnreachableGateways are the config's `localNetworkRoutes` laid nowhere:
	// no adapter stands on a subnet holding their gateway. Absent when every
	// one has its way.
	UnreachableGateways []LocalNetworkRoute `json:"unreachableGateways,omitempty"`
}

// LocalNetworkRoute is an entry of `localNetworkRoutes`, in the config's shape.
type LocalNetworkRoute struct {
	Network string `json:"network"`
	Gateway string `json:"gateway"`
}

// SessionStatus is copied from the running config. A session without ServerID
// was not raised by a client window.
type SessionStatus struct {
	ServerID    string `json:"serverId,omitempty"`
	Container   string `json:"container,omitempty"`
	Description string `json:"description,omitempty"`
	Protocol    string `json:"protocol,omitempty"`

	// NameIsAddress tells the window to hide Description as an address.
	NameIsAddress bool `json:"nameIsAddress,omitempty"`

	// IPv6 is `block`, `bypass` or `tunnel`, what the running session does with
	// the second family, absent for a port.
	IPv6 string `json:"ipv6,omitempty"`

	// Resolver is the plan the engine names with now, not the server that
	// answered last.
	Resolver *SessionResolver `json:"resolver,omitempty"`

	// BaseServerID is the server a network's rule moved the session from: a
	// window changing the settings sends its config afresh as `networkBase`.
	// Absent while the session stands on it.
	BaseServerID string `json:"baseServerId,omitempty"`

	// BaseContainer is the container of BaseServerID the session was moved
	// from. The server may be the one it stands on, entered another way.
	BaseContainer string `json:"baseContainer,omitempty"`

	// MovedByNetwork is a session a network's rule raised, whose way in the
	// window takes as the chosen one, unlike a way in a fallback took.
	MovedByNetwork bool `json:"movedByNetwork,omitempty"`

	// Terms is the config's `sessionTerms` as it stands there: a window that
	// did not raise the session builds the same config by it.
	Terms json.RawMessage `json:"terms,omitempty"`
}

// SessionResolver is the config's primary server and its transport word, as
// `dns1` and `dnsTransport` carry them. SystemDNS stands for both where the
// network's resolvers answer.
type SessionResolver struct {
	Address   string `json:"address,omitempty"`
	Transport string `json:"transport,omitempty"`
	SystemDNS bool   `json:"systemDns,omitempty"`
}

// ProxyStatus is a port session's report. Addresses travel as text to be copied
// whole.
type ProxyStatus struct {
	Listening string `json:"listening"`

	// Shared is whether the port is heard beyond this machine. Listening then
	// shows one of the addresses it is heard on.
	Shared bool `json:"shared,omitempty"`

	// Reachable is this machine's address on its network, absent when a
	// neighbour has none to dial.
	Reachable string `json:"reachable,omitempty"`

	// Addresses are this machine's address on each of its networks, Reachable's
	// first, for a machine on Wi-Fi and a cable at once.
	Addresses []ProxyAddress `json:"addresses,omitempty"`

	// Clients is how many addresses hold a flow open on the port, absent where
	// the engine does not count them, which zero would misstate.
	Clients *int `json:"clients,omitempty"`

	// Guests are the invitations in force, absent where the port takes none,
	// which an empty list would misstate. Their credentials are never sent.
	Guests []ProxyGuest `json:"guests,omitzero"`
}

// ProxyGuest is an invitation to the port. UntilMillis is Unix time, absent for
// as long as the session is up.
type ProxyGuest struct {
	ID           string `json:"id"`
	UntilMillis  int64  `json:"untilMillis,omitempty"`
	LocalNetwork bool   `json:"localNetwork,omitempty"`
}

// ProxyGuestAdmitParams invites for Seconds, zero for as long as the session is up.
type ProxyGuestAdmitParams struct {
	ID           string `json:"id"`
	User         string `json:"user"`
	Password     string `json:"password"`
	Seconds      int64  `json:"seconds,omitempty"`
	LocalNetwork bool   `json:"localNetwork,omitempty"`
}

type ProxyGuestRevokeParams struct {
	ID string `json:"id"`
}

// ProxyGuestResult says whether the port of a live session took the change.
type ProxyGuestResult struct {
	Taken bool `json:"taken"`
}

// ProxyAddressesResult answers MethodProxyAddresses in the order a session's
// ProxyStatus.Addresses would take.
type ProxyAddressesResult struct {
	Addresses []ProxyAddress `json:"addresses"`
}

// ProxyAddress names the network by netid's transport: wifi, ethernet,
// cellular or other.
type ProxyAddress struct {
	Address   string `json:"address"`
	Transport string `json:"transport"`
}

// ForeignTunnel is another adapter whose routes outrank the session's, by its
// Windows name and driver.
type ForeignTunnel struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`

	// Families is `ipv4`, `ipv6` or both: where it takes most of the public space.
	Families []string `json:"families"`
}

// LogResult answers MethodLog: everything the ring holds, redacted.
type LogResult struct {
	Lines []string `json:"lines"`
}

// DiagnosticsResult answers MethodDiagnostics: the privileged half of a state
// snapshot, as structure rather than text. No field can carry a key, a password
// or a path. TestDiagnosticsCarriesNoSecret keeps it so.
type DiagnosticsResult struct {
	Service     DiagnosticsService     `json:"service"`
	Tunnel      DiagnosticsTunnel      `json:"tunnel"`
	KillSwitch  DiagnosticsKillSwitch  `json:"killSwitch"`
	DNS         DiagnosticsDNS         `json:"dns"`
	SplitTunnel DiagnosticsSplitTunnel `json:"splitTunnel"`
	Network     DiagnosticsNetwork     `json:"network"`
	Failures    DiagnosticsFailures    `json:"failures"`
	Crashes     DiagnosticsCrashes     `json:"crashes"`

	// Sessions are the last ones the service held, oldest first, kept in memory
	// whether or not the log is. Present and empty before the first, so an
	// older service reads differently.
	Sessions []DiagnosticsSession `json:"sessions"`
}

// DiagnosticsSession is one session of the history. The server is named only
// by the client's own id, which the window turns into a place in its list.
type DiagnosticsSession struct {
	// ServerID and Container are the config's `sessionServerId` and
	// `sessionContainer`. Without ServerID no window raised the session.
	ServerID  string `json:"serverId,omitempty"`
	Container string `json:"container,omitempty"`
	Protocol  string `json:"protocol,omitempty"`

	// StartedMillis is Unix milliseconds, UTC. DurationMillis runs to now for
	// the session still up.
	StartedMillis  int64 `json:"startedMillis"`
	DurationMillis int64 `json:"durationMillis"`

	Connected bool `json:"connected"`

	ReceivedBytes uint64 `json:"receivedBytes"`
	SentBytes     uint64 `json:"sentBytes"`

	// Stages are the steps of coming up somebody saw, in their order.
	Stages []DiagnosticsStage `json:"stages,omitempty"`

	// End is absent while the session runs, otherwise `stopped`, `switched`,
	// `lowered`, `paused`, `rule`, `portal`, `restarted`, `moved`, `failed`,
	// `shutdown` or `dropped`. Failure is the error reason of a `failed` one.
	End     string `json:"end,omitempty"`
	Failure string `json:"failure,omitempty"`

	// FailureStage is how far a `failed` one got: `config`, `engine`, `engine_exited`,
	// `engine_missing`, `start_timeout`, `engine_silent` or `panic`. SystemError is
	// the OS error under it, EngineExit the AmneziaWG service's exit code.
	FailureStage string `json:"failureStage,omitempty"`
	SystemError  uint32 `json:"systemError,omitempty"`
	EngineExit   uint32 `json:"engineExit,omitempty"`
}

// DiagnosticsStage is a step of a session coming up: `network` where the start
// waited for one, `resolved`, `interface` or `answered`.
type DiagnosticsStage struct {
	Name string `json:"name"`

	// AfterMillis counts from the start on a clock nobody sets.
	AfterMillis int64 `json:"afterMillis"`
}

// DiagnosticsFailures lists what went wrong that should not have, kept whether
// or not the log is. Refusals from the outside world are only in the log.
type DiagnosticsFailures struct {
	// Total counts every failure since the process came up, past what Kept holds.
	Total int `json:"total"`

	Kept []DiagnosticsFailure `json:"kept,omitempty"`
}

// DiagnosticsFailure is one failure, without its message.
type DiagnosticsFailure struct {
	// AtMillis is Unix milliseconds, UTC.
	AtMillis int64 `json:"atMillis"`

	// Scope and Kind are the stable names declared in internal/logging.
	Scope string `json:"scope"`
	Kind  string `json:"kind"`
}

// DiagnosticsCrashes is what ended this product's programs abnormally and how
// its installs went, read from files and the system's records without a message.
type DiagnosticsCrashes struct {
	// Programs are the Application Error and Application Hang events of the last
	// 30 days, newest first. Null where the system keeps no such record.
	Programs []DiagnosticsProgramCrash `json:"programs"`

	Panics DiagnosticsPanics `json:"panics"`
	Stacks DiagnosticsStacks `json:"stacks"`

	// Installs are the runs of the setup bundle this service started, newest
	// first. Null where the service installs nothing itself.
	Installs []DiagnosticsInstall `json:"installs"`
}

// DiagnosticsProgramCrash names files and hex words, never a path.
type DiagnosticsProgramCrash struct {
	AtMillis int64 `json:"atMillis"`
	// Kind is `crash` or `hang`.
	Kind      string `json:"kind"`
	Program   string `json:"program"`
	Version   string `json:"version,omitempty"`
	Module    string `json:"module,omitempty"`
	Exception string `json:"exception,omitempty"`
	Offset    string `json:"offset,omitempty"`
}

// DiagnosticsPanics counts the runtime's reports in crash.log. The last one is
// named by its kind and its first frame outside the runtime.
type DiagnosticsPanics struct {
	Count      int    `json:"count"`
	LastMillis int64  `json:"lastMillis,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Function   string `json:"function,omitempty"`
}

// DiagnosticsStacks counts the goroutine dumps a stalled lock wrote.
type DiagnosticsStacks struct {
	Count      int   `json:"count"`
	LastMillis int64 `json:"lastMillis,omitempty"`
}

// DiagnosticsInstall is one run of the setup bundle as its Burn log tells it.
// Result and Exit are HRESULTs, `0x0` for success.
type DiagnosticsInstall struct {
	StartedMillis int64  `json:"startedMillis"`
	Version       string `json:"version,omitempty"`
	Action        string `json:"action,omitempty"`
	Result        string `json:"result,omitempty"`
	Exit          string `json:"exit,omitempty"`
	FailedPackage string `json:"failedPackage,omitempty"`
	Error         string `json:"error,omitempty"`
	Restart       string `json:"restart,omitempty"`
}

type DiagnosticsService struct {
	Release  string `json:"release"`
	Protocol int    `json:"protocol"`

	// OS is `Windows major.minor.build`.
	OS string `json:"os"`

	// Machine is the native architecture and Architecture the build's, `x64` or
	// `arm64`. They differ when the wrong installer ran, and an emulated service
	// cannot load the drivers.
	Machine      string `json:"machine,omitempty"`
	Architecture string `json:"architecture,omitempty"`

	// StartType is `automatic`, `automatic (delayed)`, `manual`, `disabled` or
	// empty.
	StartType string `json:"startType,omitempty"`

	// UptimeMillis is this process's uptime, which shows a service restarted under
	// a tunnel.
	UptimeMillis int64 `json:"uptimeMillis"`
}

type DiagnosticsTunnel struct {
	State string `json:"state"`

	// `awg`, `wireguard`, `xray` or `ss-xray`, and empty when nothing has been
	// started this run.
	Protocol string `json:"protocol,omitempty"`

	SessionMillis int64 `json:"sessionMillis"`

	// Adapter and MTU are read off the machine, not the config.
	Adapter string `json:"adapter,omitempty"`
	MTU     uint32 `json:"mtu,omitempty"`

	// WayOut is the default route each family leaves by past the tunnel, picked
	// as AmneziaWG binds its socket, absent for a family without one. Present
	// and empty where neither has one, so an older service reads differently.
	WayOut []DiagnosticsWayOut `json:"wayOut"`
	// WayOutUnread names the families, `ipv4` or `ipv6`, whose routes would
	// not read. Absent from WayOut, they are unknown rather than without one.
	WayOutUnread []string `json:"wayOutUnread,omitempty"`

	// Handshakes counts those completed this session and HandshakeGapMillis is
	// the widest wait between two. Absent for an engine without handshakes.
	Handshakes         int   `json:"handshakes,omitempty"`
	HandshakeGapMillis int64 `json:"handshakeGapMillis,omitempty"`

	// Unsettled: the session changed under the gathering twice, and the parts
	// of this report may describe two sessions.
	Unsettled bool `json:"unsettled,omitempty"`
}

type DiagnosticsWayOut struct {
	// `ipv4` or `ipv6`.
	Family string `json:"family"`

	Index     uint32 `json:"index"`
	Interface string `json:"interface,omitempty"`

	// Metric is the route's and the interface's together, as compared.
	Metric uint32 `json:"metric"`
}

type DiagnosticsKillSwitch struct {
	Mode  string `json:"mode"`
	State string `json:"state"`

	// Filters is how many are in place, Session and Persistent what holds them.
	// A strict set holds no session.
	Filters    int  `json:"filters"`
	Session    bool `json:"session"`
	Persistent bool `json:"persistent"`

	// Shortfall is as in StatusResult.
	Shortfall string `json:"shortfall,omitempty"`

	// How many local prefixes are let through them.
	Permitted int `json:"permitted"`

	// VerifiedAgoMillis is how long ago a check last read the standing set, absent
	// when none has. UnreadChecks counts the checks in a row since that could not.
	VerifiedAgoMillis int64 `json:"verifiedAgoMillis,omitempty"`
	UnreadChecks      int   `json:"unreadChecks,omitempty"`

	// History is how the protection moved since the service came up, oldest
	// first, the last 32 moves. A service without it leaves the field out.
	History []DiagnosticsProtection `json:"history,omitempty"`

	// Invisibility stands beside the mode and does not depend on it.
	Invisibility DiagnosticsInvisibility `json:"invisibility"`
}

// DiagnosticsProtection is the protection after one move. An open network means
// traffic could leave past a tunnel, not that any did.
type DiagnosticsProtection struct {
	// AtMillis is Unix milliseconds, UTC.
	AtMillis int64 `json:"atMillis"`

	// Cause is `start`, `chosen`, `trial`, `trial_over`, `lifted_for_pause`, `lifted_for_stop`,
	// `returned`, `tunnel_up`, `tunnel_down`, `hold`, `hold_over` or `checked`.
	Cause string `json:"cause"`

	// Mode, State and Shortfall are as in DiagnosticsKillSwitch.
	Mode      string `json:"mode"`
	State     string `json:"state"`
	Shortfall string `json:"shortfall,omitempty"`

	// Tunnel is whether a session was up, absent under the off mode.
	Tunnel bool `json:"tunnel,omitempty"`

	// Held is the network closed between two sessions, whatever the mode.
	Held bool `json:"held,omitempty"`

	// ChosenOnly is a block that held the chosen programs alone.
	ChosenOnly bool `json:"chosenOnly,omitempty"`
}

// DiagnosticsInvisibility counts what the refusal of the local network holds,
// with no address, not even the network's own subnet.
type DiagnosticsInvisibility struct {
	Wanted bool `json:"wanted"`

	// State is as in StatusResult.
	State string `json:"state,omitempty"`

	Filters int `json:"filters"`

	// Networks are the prefixes refused, the network's own subnet among them
	// when the local set does not cover it.
	Networks int `json:"networks"`
	Ports    int `json:"ports"`
}

type DiagnosticsDNS struct {
	Guard       string `json:"guard"`
	NameRouting string `json:"nameRouting"`

	// Resolver is as in StatusResult.
	Resolver string `json:"resolver"`

	// Resolvers are the session's resolvers in configured order, deliberately
	// unredacted.
	Resolvers []string `json:"resolvers,omitempty"`

	// Transport is `plain`, `tls`, `https`, `quic` or the unknown word the config
	// carried. Under an encrypted transport the list is one address long by design.
	Transport string `json:"transport"`

	// Queries counts names the observing resolver answered, canary refusals
	// included.
	Queries int64 `json:"queries"`

	// SpareAnswers counts answers from a resolver other than the first of its
	// set: a first one that keeps failing.
	SpareAnswers int64 `json:"spareAnswers"`

	// Routes counts the host routes those answers hold now. MostRoutes is the most
	// held at once this session.
	Routes     int `json:"routes"`
	MostRoutes int `json:"mostRoutes"`

	// Refusals counts the addresses refused by name this session, which stay
	// refused until it ends.
	Refusals int `json:"refusals"`

	// SlowestChangeMillis is the longest one answer's routes or one refusal took
	// to put in.
	SlowestChangeMillis int64 `json:"slowestChangeMillis"`

	// SharedAddresses counts the routes and refusals held now on an address
	// that names going different ways answered with.
	SharedAddresses int `json:"sharedAddresses"`

	// Unrouted counts answers that went out without their route or refusal this
	// session. UnroutedNow counts those still lacking it.
	Unrouted    int64 `json:"unrouted"`
	UnroutedNow int   `json:"unroutedNow"`
}

type DiagnosticsSplitTunnel struct {
	Installed bool   `json:"installed"`
	Active    bool   `json:"active"`
	Reason    string `json:"reason,omitempty"`

	// Mode is `off`, `include` or `exclude`. Chosen counts programs named, Tracked
	// those the driver holds.
	Mode    string `json:"mode"`
	Chosen  int    `json:"chosen"`
	Tracked int    `json:"tracked"`

	// AppBlock is absent while no program is kept off the network.
	AppBlock *DiagnosticsAppBlock `json:"appBlock,omitempty"`
}

// DiagnosticsAppBlock counts the programs without internet, never naming one.
type DiagnosticsAppBlock struct {
	// Programs are those the set could name. A program not on disk is left out.
	Programs int `json:"programs"`

	// RefusedPackets is what the set dropped for all programs together since its
	// rules last went in: a new list keeps the count, another adapter or other
	// local networks start it again. Absent on Windows, where nothing counts it.
	RefusedPackets *int64 `json:"refusedPackets,omitempty"`
}

type DiagnosticsNetwork struct {
	// `validated`, `unvalidated`, `portal` or empty, as [MethodStatus] reports it.
	Connectivity string `json:"connectivity,omitempty"`

	Interfaces []DiagnosticsInterface `json:"interfaces,omitempty"`
	Routes     []DiagnosticsRoute     `json:"routes,omitempty"`

	// Present and empty where there are none. Absent is a platform without the
	// question.
	ForeignTunnels    []ForeignTunnel `json:"foreignTunnels"`
	LoopbackResolvers []string        `json:"loopbackResolvers"`

	// Unavailable names the tables that could not be read, `interfaces` or
	// `routes`.
	Unavailable []string `json:"unavailable,omitempty"`

	// RoutesLeft counts routes past the tunnel the service laid, could not take
	// back and keeps trying: the table above cannot tell them from the user's.
	RoutesLeft int `json:"routesLeft,omitempty"`
}

type DiagnosticsInterface struct {
	Name string `json:"name"`

	// Index is how the tunnel engine names the interface in its log.
	Index uint32 `json:"index"`

	Description string   `json:"description,omitempty"`
	State       string   `json:"state"`
	MTU         uint32   `json:"mtu"`
	Addresses   []string `json:"addresses,omitempty"`
	Resolvers   []string `json:"resolvers,omitempty"`
}

type DiagnosticsRoute struct {
	Destination string `json:"destination"`
	NextHop     string `json:"nextHop,omitempty"`
	Interface   string `json:"interface,omitempty"`
	Metric      uint32 `json:"metric"`
}

// SubscribeParams says whether this connection wants the per-second statistics.
// State and errors always go. Absent means yes.
type SubscribeParams struct {
	Statistics *bool `json:"statistics,omitempty"`
}

// Wanted answers whether the samples are, absent counting as yes.
func (s SubscribeParams) Wanted() bool { return s.Statistics == nil || *s.Statistics }

// SubscribeResult numbers the subscription for MethodSubscriptionStatistics.
type SubscribeResult struct {
	Subscription uint64 `json:"subscription"`
}

type SubscriptionStatisticsParams struct {
	Subscription uint64 `json:"subscription"`
	Statistics   bool   `json:"statistics"`
}

// StatisticsParams rides NotifyStatistics. The counters are cumulative, the
// client derives the speed from the deltas.
type StatisticsParams struct {
	ReceivedBytes uint64 `json:"rxBytes"`
	SentBytes     uint64 `json:"txBytes"`

	// The selector pair is what of the counters above went by other servers than
	// the session's own, absent where none did.
	SelectorReceivedBytes uint64 `json:"selectorRxBytes,omitempty"`
	SelectorSentBytes     uint64 `json:"selectorTxBytes,omitempty"`

	// The bypass pair is the physical link less the tunnel's own datagrams, an
	// estimate, absent where none is made.
	BypassReceivedBytes uint64 `json:"bypassRxBytes,omitempty"`
	BypassSentBytes     uint64 `json:"bypassTxBytes,omitempty"`

	// LastHandshakeSeconds is Unix seconds of the last handshake, as the UAPI
	// reports it, or zero for none.
	LastHandshakeSeconds int64 `json:"lastHandshakeSeconds,omitempty"`

	// The hop fields are the current entrance and its move counts, zero where
	// nothing hops.
	HopPort     int `json:"hopPort,omitempty"`
	Hops        int `json:"hops,omitempty"`
	HopReverts  int `json:"hopReverts,omitempty"`
	HopRejected int `json:"hopRejected,omitempty"`

	// CoverBytes is what cover cost, already taken out of the counters above.
	// CoverAnswering is absent, 1 when a target answered, or 2 when none did.
	CoverBytes     uint64 `json:"coverBytes,omitempty"`
	CoverAnswering int    `json:"coverAnswering,omitempty"`

	// PostQuantum is absent when not asked for, 1 while the exchange runs, 2 on the
	// derived key, 3 back on the installation keys. For XRay 4 when REALITY agreed
	// on X25519MLKEM768 and 5 on a classical group.
	PostQuantum int `json:"postQuantum,omitempty"`

	// InterfaceMTU is the size the tunnel adapter carries now, the smaller of
	// its families on Windows, absent when unknown, as for a port.
	InterfaceMTU int `json:"interfaceMtu,omitempty"`

	// InterfaceMTUIPv4 and InterfaceMTUIPv6 are the sizes of each family, sent
	// only where both are read and differ, as automatic sizing on Windows can
	// leave them.
	InterfaceMTUIPv4 int `json:"interfaceMtuIpv4,omitempty"`
	InterfaceMTUIPv6 int `json:"interfaceMtuIpv6,omitempty"`

	// ResolverQueries and ResolverFailed are the names the session's resolver
	// took and those it left unanswered, absent where none is raised.
	ResolverQueries int64 `json:"resolverQueries,omitempty"`
	ResolverFailed  int64 `json:"resolverFailed,omitempty"`

	// ResolverServerFailures and ResolverRefusals are the names that ended in SERVFAIL or REFUSED from
	// every resolver asked. Absent where no name was asked, and from a service that does not count them.
	ResolverServerFailures *int64 `json:"resolverServerFailures,omitempty"`
	ResolverRefusals       *int64 `json:"resolverRefusals,omitempty"`

	// SampledAtMillis is when the counters were read, in milliseconds of the
	// service process's monotonic clock: only samples of one process compare.
	SampledAtMillis int64 `json:"sampledAtMillis,omitempty"`
}

type ErrorParams struct {
	Reason string `json:"reason"`
}

// StartParams is the client JSON of Verqis, the same object the Android
// channel receives, under a single key.
type StartParams struct {
	Config json.RawMessage `json:"config"`
	Order  *OrderParams    `json:"order,omitempty"`
}

// OrderParams places a start or a stop among one window's commands: a stop
// rides a connection of its own and may arrive before a start sent earlier.
type OrderParams struct {
	Client string `json:"client"`
	Seq    uint64 `json:"seq"`
}

// StopParams answers MethodStop. OpenNetwork, sent when a fallback chain ran out,
// lifts the strict mode until the next start or stop. Switching says a start
// into another server follows, and the network stays closed until it is up.
type StopParams struct {
	OpenNetwork bool `json:"openNetwork,omitempty"`
	Switching   bool `json:"switching,omitempty"`
	// Interim is the client lowering the session for its own errand, to raise
	// it again: [Status.Stops] does not count it.
	Interim bool         `json:"interim,omitempty"`
	Order   *OrderParams `json:"order,omitempty"`
}

// PauseParams answers MethodPause with the moment the pause ends. OpenNetwork lifts
// the strict mode for the pause, which would otherwise block everything.
type PauseParams struct {
	UntilMillis int64 `json:"untilMillis"`
	OpenNetwork bool  `json:"openNetwork,omitempty"`
}

// PortHoppingParams answers MethodPortHopping, durations in seconds. The empty
// object stops hopping where the session stands.
type PortHoppingParams struct {
	From      int `json:"from,omitempty"`
	To        int `json:"to,omitempty"`
	MinPeriod int `json:"minPeriod,omitempty"`
	MaxPeriod int `json:"maxPeriod,omitempty"`
	SettleFor int `json:"settleFor,omitempty"`
}

// TrafficCoverParams answers MethodTrafficCover: sizes in bytes of the whole
// packet, periods in milliseconds. The empty object turns cover off.
type TrafficCoverParams struct {
	Mode      string   `json:"mode,omitempty"`
	MinSize   int      `json:"minSize,omitempty"`
	MaxSize   int      `json:"maxSize,omitempty"`
	MinPeriod int      `json:"minPeriod,omitempty"`
	MaxPeriod int      `json:"maxPeriod,omitempty"`
	QuietFor  int      `json:"quietFor,omitempty"`
	Targets   []string `json:"targets,omitempty"`
}

// NetworkRulesParams answers MethodNetworkRules, stated in full every time.
type NetworkRulesParams struct {
	Trusted []netrules.Place `json:"trusted,omitempty"`
	Connect bool             `json:"connect,omitempty"`
}

// KillSwitchParams answers MethodKillSwitch. An empty AllowedDNS leaves DNS
// unrestricted. OnlyApps is the including list of programs the strict mode holds
// alone while no tunnel is up, empty blocks the machine.
type KillSwitchParams struct {
	Mode       string   `json:"mode"`
	AllowedDNS []string `json:"allowedDns,omitempty"`
	OnlyApps   []string `json:"onlyApps,omitempty"`
}

// KillSwitchTrialParams answers MethodKillSwitchTrial, as KillSwitchParams does.
type KillSwitchTrialParams struct {
	AllowedDNS []string `json:"allowedDns,omitempty"`
	OnlyApps   []string `json:"onlyApps,omitempty"`
}

// LogUntilParams answers MethodLogUntil. Zero is a log with no end, or none kept.
type LogUntilParams struct {
	UntilMillis int64 `json:"untilMillis"`
}

type InvisibilityParams struct {
	Enabled bool `json:"enabled"`
}

// TelegramRelayParams answers MethodTelegramRelay, stated in full every time.
type TelegramRelayParams struct {
	Enabled  bool   `json:"enabled"`
	Port     uint16 `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	telegram.Endpoints
}

// TelegramRelayResult is the port as it stands: `off`, `listening` or `failed`.
// Held is a port refusing its flows while the kill switch blocks with no tunnel.
type TelegramRelayResult struct {
	State string `json:"state"`
	Port  uint16 `json:"port,omitempty"`
	Held  bool   `json:"held,omitempty"`
}

// TelegramCheckParams names the endpoints to check, which need not be the
// port's: the screen checks what it shows.
type TelegramCheckParams struct {
	telegram.Endpoints
}

// TelegramCheckResult is one reach a datacenter, or Held with none asked.
type TelegramCheckResult struct {
	Datacenters []telegram.Reach `json:"datacenters"`
	Held        bool             `json:"held,omitempty"`
}

// LocalPortsParams answers MethodLocalPorts, stated in full every time.
type LocalPortsParams struct {
	Ports []uint16 `json:"ports,omitempty"`
}

type SplitTunnelTakeParams struct {
	// Manual keeps the original's service from starting with Windows.
	Manual bool `json:"manual"`
}

// SplitTunnelResult answers MethodSplitTunnelStatus.
type SplitTunnelResult struct {
	Installed bool `json:"installed"`

	// A policy is in the driver right now.
	Active bool `json:"active"`

	// Partial: chosen programs that start now may miss the policy, on Linux
	// while the watcher of starts is down or a file system goes unmarked.
	Partial bool `json:"partial,omitempty"`

	// Reason is empty when the driver is usable, else `mullvad`, `original`,
	// `original_driver`, `foreign`, `unloading` or `no_access`. Lacking rights is
	// a failure, not a reason.
	Reason string `json:"reason,omitempty"`

	// Returnable: the original client is stopped since the driver was taken from it.
	Returnable bool `json:"returnable,omitempty"`

	// Tracked are the chosen paths the driver carries now, as the client
	// spelled them.
	Tracked []string `json:"tracked,omitempty"`

	// Rejected are the chosen paths the driver or the kill switch could not
	// name, as the client spelled them: nothing holds them.
	Rejected []string `json:"rejected,omitempty"`

	// Unreached are the other adapters whose networks the chosen programs
	// cannot reach: the driver gives them the physical address for any
	// destination outside the private ranges.
	Unreached []SplitUnreached `json:"unreached,omitempty"`

	// Folders are the chosen folders of the policy in force, with the programs
	// each came to.
	Folders []SplitFolder `json:"folders,omitempty"`

	// ProgramLimit is how many programs one list hands the driver and the kill
	// switch, folders' contents included. A folder past it is truncated.
	ProgramLimit int `json:"programLimit,omitempty"`
}

// SplitFolder is one chosen folder: its path as the client spelled it, the
// programs found in it, none for a folder gone, and whether the limit cut some.
type SplitFolder struct {
	Path      string `json:"path"`
	Programs  int    `json:"programs"`
	Truncated bool   `json:"truncated,omitempty"`
}

// SplitUnreached is one adapter by its Windows name and driver.
type SplitUnreached struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// MaxUploadBytes is the largest table one upload carries.
const MaxUploadBytes = 64 << 20

type GeoUploadBeginParams struct {
	Size int64 `json:"size"`
}

// GeoUploadBeginResult names the upload the chunks and the install refer to.
type GeoUploadBeginResult struct {
	Upload int64 `json:"upload"`
}

// GeoUploadChunkParams carries the piece that starts where the last one ended.
type GeoUploadChunkParams struct {
	Upload int64  `json:"upload"`
	Offset int64  `json:"offset"`
	Data   []byte `json:"data"`
}

// GeoUploadCommitParams closes an upload with the lowercase hex SHA-256 of
// the whole. A mismatch drops it.
type GeoUploadCommitParams struct {
	Upload int64  `json:"upload"`
	Sha256 string `json:"sha256"`
}

// GeoTablesParams names the committed uploads of both tables of one download.
type GeoTablesParams struct {
	Geoip   int64 `json:"geoip"`
	Geosite int64 `json:"geosite"`
}

// GeoTablesResult answers MethodGeoStatus with the SHA-256 of what is held, empty
// when nothing is.
type GeoTablesResult struct {
	Geoip   string `json:"geoip,omitempty"`
	Geosite string `json:"geosite,omitempty"`
}

// GeoExtraTable is one provider's table: `geoip` or `geosite`, and the
// lowercase hex SHA-256 of its bytes.
type GeoExtraTable struct {
	Kind   string `json:"kind"`
	Digest string `json:"digest"`
}

// GeoExtraTablesResult answers MethodGeoExtraStatus.
type GeoExtraTablesResult struct {
	Tables []GeoExtraTable `json:"tables"`
}

// GeoExtraInstallParams names the committed upload of one trimmed table.
type GeoExtraInstallParams struct {
	Kind   string `json:"kind"`
	Upload int64  `json:"upload"`
}

// GeoExtraInstallResult names the stored table by the digest the service took.
type GeoExtraInstallResult struct {
	Digest string `json:"digest"`
}

// GeoExtraRetainParams lists the tables to keep. MethodGeoExtraRetain answers {}.
type GeoExtraRetainParams struct {
	Tables []GeoExtraTable `json:"tables"`
}

// RuleListsResult answers MethodRuleListsStatus with the lowercase hex SHA-256
// of each list held.
type RuleListsResult struct {
	Digests []string `json:"digests"`
}

// RuleListInstallParams names the committed upload of one list file.
type RuleListInstallParams struct {
	Upload int64 `json:"upload"`
}

// RuleListInstallResult names the stored list by the digest the service took.
type RuleListInstallResult struct {
	Digest string `json:"digest"`
}

// RuleListsRetainParams lists the lists to keep. MethodRuleListsRetain answers {}.
type RuleListsRetainParams struct {
	Digests []string `json:"digests"`
}

// ExplainRouteParams asks MethodExplainRoute about one name, one address, or a
// name and the addresses it resolved to. With a Program, the answer's `app`
// says what the session does with that executable's flows.
type ExplainRouteParams struct {
	Name      string   `json:"name,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Program   string   `json:"program,omitempty"`
}

// ReconfigureResult answers MethodReconfigure. FlowsDropped: the session raised
// its way out anew, so open connections reopened. WaitsFor names why a config
// not applied waits for a reconnect.
type ReconfigureResult struct {
	Applied      bool   `json:"applied"`
	FlowsDropped bool   `json:"flowsDropped,omitempty"`
	WaitsFor     string `json:"waitsFor,omitempty"`
}

// ProbeResolverParams names the resolver MethodProbeResolver asks. Datagram
// insists on UDP.
type ProbeResolverParams struct {
	Address  string `json:"address"`
	Datagram bool   `json:"datagram,omitempty"`
}

// ProbeResolverResult carries Answered only where the session could ask.
type ProbeResolverResult struct {
	Answered *bool `json:"answered,omitempty"`
}

// CheckResolverParams names the resolver MethodCheckResolver asks and the
// transport, "plain", "tls", "https" or "quic".
type CheckResolverParams struct {
	Address   string `json:"address"`
	Transport string `json:"transport"`
}

// CheckResolverResult carries Verdict only where the session could ask.
type CheckResolverResult struct {
	Verdict *resolverprobe.Verdict `json:"verdict,omitempty"`
}

type PortHolderParams struct {
	Port int `json:"port"`
}

// PortHolderResult is empty when nothing listens or the holder will not open.
type PortHolderResult struct {
	PID  int    `json:"pid,omitempty"`
	Name string `json:"name,omitempty"`
}

// CompareResolversParams names what MethodCompareResolvers asks, and whom
// through the tunnel.
type CompareResolversParams struct {
	Name     string `json:"name"`
	Resolver string `json:"resolver"`
}

// ForgetServersParams names the deleted servers by their `sessionServerId`.
type ForgetServersParams struct {
	ServerIDs []string `json:"serverIds"`
}

// SetNetworkServersParams is the `networkServers` array of the config.
type SetNetworkServersParams struct {
	Entries json.RawMessage `json:"entries"`
}

// SetNetworkServersResult says whether a session took the rules: none is up
// between a stop and the next start.
type SetNetworkServersResult struct {
	Taken bool `json:"taken"`
}

// ResolveServerParams names the server and the resolvers the client would
// hand a session for it.
type ResolveServerParams struct {
	Host      string   `json:"host"`
	Resolvers []string `json:"resolvers,omitempty"`
}

// ResolveServerResult answers in the order a session would try them.
type ResolveServerResult struct {
	Addresses []string `json:"addresses"`
}

// ReachServerParams carries the addresses to open a TCP connection to, host and
// port, and the XRay document of an entrance to greet, each under Timeout in
// milliseconds. Either may be left out.
type ReachServerParams struct {
	Doors    []string `json:"doors,omitempty"`
	Document string   `json:"document,omitempty"`
	Timeout  int64    `json:"timeout"`
}

// ReachServerResult answers the doors in their order: `open`, `refused` or
// `silent`. Greeting is absent for an entrance that opens with no TLS over TCP.
type ReachServerResult struct {
	Doors    []string       `json:"doors,omitempty"`
	Greeting *ReachGreeting `json:"greeting,omitempty"`
}

// ReachGreeting is what came back to the entrance's own name, to another asked
// only when nothing whole did, and once that was heard, to REALITY's own name
// with no key: `accepted`, `stranger`, `refused`, `broken`, `cut` or `silent`.
type ReachGreeting struct {
	Own     string `json:"own"`
	Other   string `json:"other,omitempty"`
	Keyless string `json:"keyless,omitempty"`
}

// ProbeXrayParams carries Timeout in milliseconds for each document apart, and
// AtOnce, the cores raised together (zero leaves the default). FreezeHost asks
// that host past the freeze threshold instead of the probe page.
type ProbeXrayParams struct {
	Documents  []string `json:"documents"`
	Timeout    int64    `json:"timeout"`
	AtOnce     int      `json:"atOnce,omitempty"`
	FreezeHost string   `json:"freezeHost,omitempty"`
}

// ProbeXrayResult answers the documents in their order.
type ProbeXrayResult struct {
	Answers []ProbeXrayAnswer `json:"answers"`
}

// ProbeXrayAnswer carries RoundTrip in milliseconds, only when answered.
// Unaskable is `document` or `core` for an entrance that could not be asked,
// Frozen a stalled or cut FreezeHost answer, Silence why one went unanswered.
type ProbeXrayAnswer struct {
	Answered  bool   `json:"answered"`
	RoundTrip int64  `json:"roundTrip,omitempty"`
	Unaskable string `json:"unaskable,omitempty"`
	Frozen    bool   `json:"frozen,omitempty"`
	Silence   string `json:"silence,omitempty"`
}

// ValidateXrayParams carries the document an import is about to keep.
type ValidateXrayParams struct {
	Document string `json:"document"`
}

// ValidateXrayResult carries no rejection for a document the core builds.
type ValidateXrayResult struct {
	Rejection *XrayRejection `json:"rejection,omitempty"`
}

// XrayRejection names the part of a document the core refused: the section as
// the document spells it, and the tag of the outbound when that is the part.
type XrayRejection struct {
	Section string `json:"section"`
	Tag     string `json:"tag,omitempty"`
	Message string `json:"message"`
}

// UpdateParams carries the manifest as the signed text: a signature is over bytes.
type UpdateParams struct {
	Manifest  string `json:"manifest"`
	Signature string `json:"signature"`
}

// UpdateResult names the version whose installer is running. The service raises
// the new client once it is up.
type UpdateResult struct {
	Version string `json:"version"`
}

// DpiStatusResult answers MethodDpiStatus. Component is `absent`, `installed`,
// `blocked` or `unsupported`. Version is the zapret2 release installed or
// offered.
type DpiStatusResult struct {
	Component string `json:"component"`
	Version   string `json:"version,omitempty"`

	// Failure is the word of the last install or removal that failed, empty
	// after a success. The elevated helper reports only its exit code.
	Failure string `json:"failure,omitempty"`
}

// DpiProbeParams carries the candidates, Timeout per address and Budget for the whole call in
// milliseconds: at Budget the service answers what it measured. Run names the client's search,
// FirstOnly asks the first address alone. An older client sends neither.
type DpiProbeParams struct {
	Name       string            `json:"name"`
	Candidates []json.RawMessage `json:"candidates"`
	Timeout    int64             `json:"timeout"`
	Budget     int64             `json:"budget,omitempty"`
	Run        int64             `json:"run,omitempty"`
	FirstOnly  bool              `json:"firstOnly,omitempty"`
}

// DpiProbeResult answers by index into the candidates, as the Android router
// does. Over says the call ended at its budget or a stop before every
// candidate was measured.
type DpiProbeResult struct {
	Results []DpiProbeOutcome `json:"results"`
	Over    bool              `json:"over,omitempty"`
}

// DpiProbeStopParams names the run to stop, none stops whichever runs.
type DpiProbeStopParams struct {
	Run int64 `json:"run,omitempty"`
}

// DpiProbeQUICParams asks for one QUIC Initial, Timeout per address in
// milliseconds. Run is the search it belongs to, Budget what is left of the
// search's time, and an older client sends neither. The answer is a [DpiProbeQUICResult].
type DpiProbeQUICParams struct {
	Name    string `json:"name"`
	Timeout int64  `json:"timeout"`
	Run     int64  `json:"run,omitempty"`
	Budget  int64  `json:"budget,omitempty"`
}

// DpiProbeQUICResult is a [DpiProbeOutcome] without an index. Over is a probe
// stopped or out of time before an answer, which is no verdict at all.
type DpiProbeQUICResult struct {
	DpiProbeOutcome
	Over bool `json:"over,omitempty"`
}

type DpiProbeOutcome = zapret.Outcome

// AppTrafficResult answers MethodAppTraffic. A new SinceMillis means counting
// started over, and the totals are taken afresh from it.
type AppTrafficResult struct {
	SinceMillis int64               `json:"sinceMillis"`
	Programs    []AppTrafficProgram `json:"programs"`

	// SampledAtMillis is when the counts were read, as the statistics' field is:
	// the time between two is what their bytes moved in, however late each came.
	SampledAtMillis int64 `json:"sampledAtMillis,omitempty"`
}

type AppTrafficProgram struct {
	Path     string `json:"path"`
	Name     string `json:"name"`
	Received uint64 `json:"received"`
	Sent     uint64 `json:"sent"`

	// Sandboxed: run by Flatpak or Snap, which the split cannot reach.
	Sandboxed bool `json:"sandboxed,omitempty"`
}

// ProgramsResult answers MethodSplitTunnelPrograms: every distinct executable
// running on the machine, by executable rather than by process.
type ProgramsResult struct {
	Programs []RunningProgram `json:"programs"`
}

// RunningProgram carries the name beside the path so the client need not cut it.
type RunningProgram struct {
	Path   string `json:"path"`
	Name   string `json:"name"`
	System bool   `json:"system,omitempty"`
}
