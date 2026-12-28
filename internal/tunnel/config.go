// Package tunnel turns the client config into a running session: an AmneziaWG
// tunnel, an XRay one, or a port in front of either.
package tunnel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"verqis-service/internal/addrlist"
	"verqis-service/internal/dnsroute"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/netrules"
	"verqis-service/internal/tunnel/xray"

	"verqis.local/wgextras"
)

// Name is what amneziawg-windows derives the adapter GUID, the tunnel service
// name and the UAPI pipe from, and the interface and UAPI socket on Linux. It
// must differ from the original client's "AmneziaVPN".
const Name = "Verqis"

var (
	ErrInvalidConfig  = errors.New("invalid config")
	ErrAlreadyRunning = errors.New("tunnel already running")
	ErrAdapterFailed  = errors.New("the tunnel adapter could not be created")

	// ErrAdapterBlocked and ErrAdapterServiceOff are an [ErrAdapterFailed] whose cause is known.
	ErrAdapterBlocked    = fmt.Errorf("%w: a system policy blocks the installation of devices", ErrAdapterFailed)
	ErrAdapterServiceOff = fmt.Errorf("%w: the Network Setup Service is disabled", ErrAdapterFailed)

	// ErrRoutingConflict is another program's routing where the tunnel lays
	// its own. It is not retried, as it does not pass with time.
	ErrRoutingConflict = errors.New("another program holds the tunnel's routing")
	ErrStartFailed     = errors.New("tunnel failed to start")
	ErrNothingToPause  = errors.New("no tunnel to come back to")

	// ErrCountryTable is a config naming countries the table cannot be read
	// for: started anyway, it would route them as though no rule named them.
	ErrCountryTable = errors.New("the country table could not be read")

	// ErrCategoryTable is a config naming a category whose table cannot be read.
	ErrCategoryTable = errors.New("the category table could not be read")

	// ErrRuleList is a config naming a rule list the store does not hold whole.
	ErrRuleList = errors.New("a rule list could not be read")

	// ErrPortUnavailable is a proxy port another program holds, or one the
	// system keeps for itself.
	ErrPortUnavailable = errors.New("the proxy port cannot be listened on")

	// ErrServerUnresolved is a server name neither the encrypted resolvers nor
	// the network answered.
	ErrServerUnresolved = errors.New("the server's name did not resolve")

	// ErrHandshakeTimeout is a running tunnel the far end never answered.
	ErrHandshakeTimeout = errors.New("no handshake completed")

	// ErrSplitTunnel is a session taken down because the driver would not carry
	// its list of applications.
	ErrSplitTunnel = errors.New("split tunneling by application failed")

	// ErrKillSwitchUnsaved is a mode in force that the next boot will not restore.
	ErrKillSwitchUnsaved = errors.New("the kill switch mode was not written down")
)

// The obfuscation parameters of AmneziaWG, spelled the same way in the client
// JSON and in a wg-quick document, so one list serves both.
var obfuscationKeys = []string{
	"Jc", "Jmin", "Jmax",
	"S1", "S2", "S3", "S4",
	"H1", "H2", "H3", "H4",
	"I1", "I2", "I3", "I4", "I5",
	"HeaderProtectionKey", "ContentPaddingAddition",
	"RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout",
	"MaxHandshakeAttempts", "RandomTrailers", "DisableCookies",
}

const (
	protocolAwg       = "awg"
	protocolWireGuard = "wireguard"
	protocolXray      = "xray"
	protocolSSXray    = "ssxray"
)

// ProtocolOf reads the one key that decides which tunnel this config describes.
func ProtocolOf(raw []byte) (string, error) {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return "", ErrInvalidConfig
	}
	return field(document, "protocol"), nil
}

// startTerms is a config and what the manager starts a session by, read off it once.
type startTerms struct {
	raw      []byte
	protocol string
	proxy    ProxySession
	identity identityMemo

	waitsForNetwork bool
	returns         bool
}

func startTermsOf(raw []byte) (startTerms, error) {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return startTerms{raw: raw}, ErrInvalidConfig
	}
	return startTerms{
		raw:             raw,
		protocol:        field(document, "protocol"),
		proxy:           proxySessionOf(document),
		identity:        identityMemoFrom(raw, document),
		waitsForNetwork: field(document, "waitForNetwork") == "true",
		returns:         reconnectsOnNetworkChange(document),
	}, nil
}

// SessionIdentity is how a client recognises its own session. A config started
// by hand carries no ServerID and belongs to no client.
type SessionIdentity struct {
	ServerID    string
	Container   string
	Description string
	Protocol    string

	// NameIsAddress: a server nobody named is called by its address, and the
	// window hides it as one.
	NameIsAddress bool

	// ConfigDigest is the settings the client raised the session with, so a
	// window that did not raise it can tell they have changed since.
	ConfigDigest string

	// IPv6 is `block`, `bypass` or `tunnel`: what the session does with the
	// second family. Empty for a port, or a config naming no routes.
	IPv6 string

	// Resolver is the plan the session names with, read the way its engine
	// reads it.
	Resolver SessionResolver

	// Base is the way in a network's rule moved the session from, zero while it stands there.
	Base netrules.Way

	// MovedByNetwork is a session a network's rule raised, on another way or back on the base.
	MovedByNetwork bool

	// Terms is the config's `sessionTerms` as JSON, for the client alone.
	Terms string
}

func (s SessionIdentity) Known() bool { return s != SessionIdentity{} }

// SessionResolver is the primary server of the config and how it is reached,
// in the config's words, or SystemDNS where the network's resolvers answer.
// It is never the server that answered last.
type SessionResolver struct {
	Address   string
	Transport string
	SystemDNS bool
}

func (r SessionResolver) Known() bool { return r != SessionResolver{} }

// identityMemo holds the identity of the current config. A config is replaced
// whole and never written into, so the same bytes are the same one.
type identityMemo struct {
	raw []byte
	of  SessionIdentity

	// chosenInTunnel is [RouteAnswer.ChosenInTunnel] of the config.
	chosenInTunnel bool
}

func identityMemoFrom(raw []byte, document map[string]any) identityMemo {
	return identityMemo{
		raw:            raw,
		of:             identityOf(document),
		chosenInTunnel: appSplitOf(document).Mode == "include",
	}
}

func sameBytes(left, right []byte) bool {
	return len(left) > 0 && len(left) == len(right) && &left[0] == &right[0]
}

func (m *Manager) sessionIdentity(raw []byte) SessionIdentity { return m.identityMemoOf(raw).of }

func (m *Manager) identityMemoOf(raw []byte) identityMemo {
	m.mutex.Lock()
	memo := m.identity
	m.mutex.Unlock()
	if sameBytes(memo.raw, raw) {
		return memo
	}
	read := identityMemo{raw: raw}
	if document, ok := jsondoc.Decode(raw); ok {
		read = identityMemoFrom(raw, document)
	}
	m.mutex.Lock()
	// A config dropped meanwhile must not be held here.
	if sameBytes(m.config, raw) {
		m.identity = read
	}
	m.mutex.Unlock()
	return read
}

// dropConfigLocked forgets the config and what was read off it.
func (m *Manager) dropConfigLocked() {
	m.config = nil
	m.identity = identityMemo{}
}

func sessionIdentityOf(raw []byte) SessionIdentity {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return SessionIdentity{}
	}
	return identityOf(document)
}

func identityOf(document map[string]any) SessionIdentity {
	description := field(document, "description")
	protocol := field(document, "protocol")
	host := field(document, "hostName")
	if data, ok := jsondoc.ProtocolData(document, protocol); ok {
		host = first(field(data, "hostName"), host)
	}
	_, parseErr := netip.ParseAddr(description)
	return SessionIdentity{
		ServerID:    field(document, "sessionServerId"),
		Container:   field(document, "sessionContainer"),
		Description: description,
		Protocol:    protocol,
		NameIsAddress: description != "" &&
			(strings.EqualFold(description, host) || parseErr == nil),
		ConfigDigest: field(document, "sessionConfigDigest"),
		IPv6:         sessionIPv6Of(document, protocol),
		Resolver:     sessionResolverOf(document, protocol),
		Base:         networkBaseOf(document),
		Terms:        sessionTermsOf(document),

		MovedByNetwork: document["networkMoved"] == true,
	}
}

func sessionTermsOf(document map[string]any) string {
	terms, ok := document["sessionTerms"].(map[string]any)
	if !ok {
		return ""
	}
	text, err := json.Marshal(terms)
	if err != nil {
		return ""
	}
	return string(text)
}

// sessionIPv6Of reads the family as the client reads a running config: XRay
// by its word, the WireGuard family by the pair of routes and address.
func sessionIPv6Of(document map[string]any, protocol string) string {
	if proxied(document) {
		return ""
	}
	switch protocol {
	case protocolXray, protocolSSXray:
		return xray.IPv6FamilyOf(field(document, "ipv6Mode")).String()
	case protocolAwg, protocolWireGuard:
		data, ok := jsondoc.ProtocolData(document, protocol)
		if !ok {
			return ""
		}
		return ipv6ModeOfRoutes(data)
	}
	return ""
}

// ipv6ModeOfRoutes must agree with the client's rule of the same name: the
// window that did not raise the session reads the family from here.
func ipv6ModeOfRoutes(data map[string]any) string {
	line, err := allowedIPs(data)
	if err != nil {
		return ""
	}
	if !slices.ContainsFunc(strings.Split(line, ","), isIPv6Default) {
		return "bypass"
	}
	if slices.ContainsFunc(strings.Split(field(data, "client_ip"), ","), isIPv6Entry) {
		return "tunnel"
	}
	return "block"
}

func isIPv6Default(entry string) bool {
	address, bits, found := strings.Cut(strings.TrimSpace(entry), "/")
	if !found || strings.Contains(bits, "/") {
		return false
	}
	length, err := strconv.Atoi(strings.TrimSpace(bits))
	return err == nil && length == 0 && isIPv6Entry(address)
}

func isIPv6Entry(entry string) bool {
	address, _, _ := strings.Cut(entry, "/")
	parsed, err := netip.ParseAddr(strings.TrimSpace(address))
	return err == nil && parsed.Is6()
}

// sessionResolverOf is what the engine's resolver was built from: the
// WireGuard family alone takes the network's resolvers.
func sessionResolverOf(document map[string]any, protocol string) SessionResolver {
	switch protocol {
	case protocolXray, protocolSSXray:
		transport, _ := dnsroute.ParseTransport(field(document, "dnsTransport"))
		return SessionResolver{Address: field(document, "dns1"), Transport: string(transport)}
	case protocolAwg, protocolWireGuard:
		transport, systemDNS := resolverPlanOf(document)
		if systemDNS {
			return SessionResolver{Transport: string(transport), SystemDNS: true}
		}
		return SessionResolver{Address: field(document, "dns1"), Transport: string(transport)}
	}
	return SessionResolver{}
}

// FromClientJSON parses the object the tunnel channel sends — the same one the
// Android side receives, key for key.
func FromClientJSON(raw []byte) (*wgConfig, error) {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return nil, ErrInvalidConfig
	}
	return wgConfigOf(document)
}

func wgConfigOf(document map[string]any) (*wgConfig, error) {
	text, err := wgQuickOf(document)
	if err != nil {
		return nil, err
	}
	config, err := parseWgQuick(text, Name)
	if err != nil {
		// The parse error quotes the value it stumbled on, and it stumbles on keys.
		return nil, ErrInvalidConfig
	}
	config.DeduplicateNetworkEntries()
	return config, nil
}

// serverResolversOf reads the encrypted resolvers the client names for the
// server's own name, asked before the built-in ones.
func serverResolversOf(document map[string]any) []string {
	return jsondoc.Texts(document, "serverResolvers")
}

// HopPlanFrom reads the port band from the config, where it rides so a restarted
// service raises the same session. The address is the engine's to report.
func HopPlanFrom(raw []byte) wgextras.HopPlan {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return wgextras.HopPlan{}
	}
	return hopPlanOf(document)
}

// withHopPlan is [raw] hopping by [plan], or not at all for one that is not
// [wgextras.HopPlan.Valid]. It is nil for a config that is not an object.
func withHopPlan(raw []byte, plan wgextras.HopPlan) []byte {
	var document map[string]json.RawMessage
	if json.Unmarshal(raw, &document) != nil || document == nil {
		return nil
	}
	delete(document, "portHopping")
	if plan.Valid() {
		block, err := json.Marshal(map[string]int{
			"from":      plan.From,
			"to":        plan.To,
			"minPeriod": int(plan.MinPeriod / time.Second),
			"maxPeriod": int(plan.MaxPeriod / time.Second),
			"settleFor": int(plan.SettleFor / time.Second),
		})
		if err != nil {
			return nil
		}
		document["portHopping"] = block
	}
	hopping, err := json.Marshal(document)
	if err != nil {
		return nil
	}
	return hopping
}

func hopPlanOf(document map[string]any) wgextras.HopPlan {
	block, ok := document["portHopping"].(map[string]any)
	if !ok {
		return wgextras.HopPlan{}
	}
	plan := wgextras.HopPlanOf(
		intField(block, "from"),
		intField(block, "to"),
		intField(block, "minPeriod"),
		intField(block, "maxPeriod"),
		intField(block, "settleFor"),
	)
	if !plan.Valid() {
		return wgextras.HopPlan{}
	}
	return plan
}

// TrafficCover is the whole of what a session needs to cover itself: the
// profile, the address of the tunnel to send from, and what to echo off.
type TrafficCover struct {
	Plan wgextras.CoverPlan

	// Source is every interface address, the target's family picks one.
	Source []netip.Addr

	// Targets are tried in order: the tunnel gateway, then the resolver, which the
	// config may point elsewhere.
	Targets []netip.Addr
}

// Sendable is a profile with somewhere to send from and something to send at.
func (c TrafficCover) Sendable() bool {
	return c.Plan.Valid() && len(c.Source) > 0 && len(c.Targets) > 0
}

// TrafficCoverFrom reads cover from the config, where it rides so a restarted
// service raises the same session. The client chooses the targets.
func TrafficCoverFrom(raw []byte) TrafficCover {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return TrafficCover{}
	}
	return trafficCoverOf(document)
}

func trafficCoverOf(document map[string]any) TrafficCover {
	block, ok := document["trafficCover"].(map[string]any)
	if !ok {
		return TrafficCover{}
	}
	plan := wgextras.CoverPlanOf(
		field(block, "mode"),
		intField(block, "minSize"),
		intField(block, "maxSize"),
		intField(block, "minPeriod"),
		intField(block, "maxPeriod"),
		intField(block, "quietFor"),
	)
	if !plan.Valid() {
		return TrafficCover{}
	}

	protocol := field(document, "protocol")
	data, ok := jsondoc.ProtocolData(document, protocol)
	if !ok {
		return TrafficCover{}
	}
	cover := TrafficCover{
		Plan:    plan,
		Source:  addrlist.Split(field(data, "client_ip")),
		Targets: addressesOf(block["targets"]),
	}
	if len(cover.Targets) == 0 {
		// The session's resolvers are the fallback.
		cover.Targets = addrlist.Split(
			field(document, "dns1") + "," + field(document, "dns2"),
		)
	}
	return cover
}

func addressesOf(value any) []netip.Addr {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	written := make([]string, 0, len(list))
	for _, entry := range list {
		if text, ok := entry.(string); ok {
			written = append(written, text)
		}
	}
	return addrlist.Parse(written)
}

// sessionExtras is what a start and a server change read off the config
// besides the tunnel, its first hop and its routing, none of which can fail.
type sessionExtras struct {
	table       routeTable
	hop         wgextras.HopPlan
	cover       TrafficCover
	postQuantum PostQuantumPlan
	resolvers   []string
}

func sessionExtrasOf(document map[string]any, routing NameRouting) sessionExtras {
	return sessionExtras{
		table:       routeTableOf(document, routing),
		hop:         hopPlanOf(document),
		cover:       trafficCoverOf(document),
		postQuantum: postQuantumOf(document),
		resolvers:   serverResolversOf(document),
	}
}

// tunnelServiceFilters reproduces enableFirewall of amneziawg-windows: where
// false, the tunnel service installs no filters and ours are the only ones.
func tunnelServiceFilters(config *wgConfig) bool {
	if len(config.Peers) != 1 || config.Interface.TableOff {
		return false
	}
	for _, allowed := range config.Peers[0].AllowedIPs {
		if allowed.Cidr == 0 && allowed.IP.IsUnspecified() {
			return true
		}
	}
	return false
}

// WgQuickFromClientJSON is the whole translation, kept text-in text-out so the
// mapping can be tested without a driver.
func WgQuickFromClientJSON(raw []byte) (string, error) {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return "", ErrInvalidConfig
	}
	return wgQuickOf(document)
}

func wgQuickOf(document map[string]any) (string, error) {
	protocol := field(document, "protocol")
	if protocol != protocolAwg && protocol != protocolWireGuard {
		return "", fmt.Errorf("%w: protocol %q", ErrInvalidConfig, protocol)
	}

	data, ok := jsondoc.ProtocolData(document, protocol)
	if !ok {
		return "", fmt.Errorf("%w: no %s_config_data", ErrInvalidConfig, protocol)
	}

	host := first(field(data, "hostName"), field(document, "hostName"))
	if answered, ok := answeringAddressOf(document); ok {
		host = answered
	}
	port := field(data, "port")
	if host == "" || port == "" {
		return "", fmt.Errorf("%w: no endpoint", ErrInvalidConfig)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}

	var out strings.Builder
	out.WriteString("[Interface]\n")
	if err := write(&out, "PrivateKey", field(data, "client_priv_key")); err != nil {
		return "", err
	}
	if err := write(&out, "Address", field(data, "client_ip")); err != nil {
		return "", err
	}
	if err := writeOptional(&out, "MTU", field(data, "mtu")); err != nil {
		return "", err
	}
	// One reading of the policy for both lines below.
	routing := nameRoutingOf(document)
	if dns := dnsLine(document, routing); dns != "" {
		if err := writeOptional(&out, "DNS", dns); err != nil {
			return "", err
		}
	}
	if routing.OwnsRoutes() {
		// Keeps the tunnel from installing a kill switch over the resolver's bypass routes.
		if err := writeOptional(&out, "Table", "off"); err != nil {
			return "", err
		}
	}
	// A native WireGuard config keeps `protocol: wireguard`, so its flag decides.
	if protocol == protocolAwg || boolField(data, "isObfuscationEnabled") {
		for _, key := range obfuscationKeys {
			if err := writeOptional(&out, key, field(data, key)); err != nil {
				return "", err
			}
		}
	}

	out.WriteString("\n[Peer]\n")
	if err := write(&out, "PublicKey", field(data, "server_pub_key")); err != nil {
		return "", err
	}
	if err := writeOptional(&out, "PresharedKey", field(data, "psk_key")); err != nil {
		return "", err
	}
	allowed, err := allowedIPsFor(document, data, routing)
	if err != nil {
		return "", err
	}
	if err := write(&out, "AllowedIPs", allowed); err != nil {
		return "", err
	}
	if err := write(&out, "Endpoint", host+":"+port); err != nil {
		return "", err
	}
	if err := writeOptional(&out, "PersistentKeepalive", field(data, "persistent_keep_alive")); err != nil {
		return "", err
	}
	return out.String(), nil
}

// write requires a value. Line breaks are refused, since they would let an imported
// config append settings of its own such as a PostUp command.
func write(out *strings.Builder, key, value string) error {
	if value == "" {
		return fmt.Errorf("%w: no %s", ErrInvalidConfig, key)
	}
	return writeOptional(out, key, value)
}

func writeOptional(out *strings.Builder, key, value string) error {
	if value == "" {
		return nil
	}
	if strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("%w: %s spans lines", ErrInvalidConfig, key)
	}
	out.WriteString(key)
	out.WriteString(" = ")
	out.WriteString(value)
	out.WriteByte('\n')
	return nil
}

// allowedIPs refuses a config naming no addresses rather than guessing:
// wg-quick would assume everything, the Android module nothing.
func allowedIPs(data map[string]any) (string, error) {
	list, _ := data["allowed_ips"].([]any)
	parts := make([]string, 0, len(list))
	for _, item := range list {
		if text := strings.TrimSpace(jsondoc.Text(item)); text != "" {
			parts = append(parts, text)
		}
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("%w: no allowed_ips", ErrInvalidConfig)
	}
	return strings.Join(parts, ", "), nil
}

// Every value but `port` arrives as a string, as it does on Android.
func field(source map[string]any, key string) string {
	return jsondoc.Field(source, key)
}

func first(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func join(values ...string) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" {
			parts = append(parts, value)
		}
	}
	return strings.Join(parts, ", ")
}

// withTrafficCover is [raw] covered by [cover], or not at all for a plan that
// is not valid. It is nil for a config that is not an object.
func withTrafficCover(raw []byte, cover TrafficCover) []byte {
	var document map[string]json.RawMessage
	if json.Unmarshal(raw, &document) != nil || document == nil {
		return nil
	}
	delete(document, "trafficCover")
	if plan := cover.Plan; plan.Valid() {
		block := map[string]any{
			"mode":      plan.Mode.String(),
			"minSize":   plan.MinSize,
			"maxSize":   plan.MaxSize,
			"minPeriod": plan.MinPeriod.Milliseconds(),
			"maxPeriod": plan.MaxPeriod.Milliseconds(),
		}
		if plan.Mode == wgextras.CoverQuiet {
			block["quietFor"] = plan.QuietFor.Milliseconds()
		}
		if len(cover.Targets) > 0 {
			block["targets"] = cover.Targets
		}
		written, err := json.Marshal(block)
		if err != nil {
			return nil
		}
		document["trafficCover"] = written
	}
	covered, err := json.Marshal(document)
	if err != nil {
		return nil
	}
	return covered
}
