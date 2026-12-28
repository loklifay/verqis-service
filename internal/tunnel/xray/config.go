// Package xray runs an XRay outbound behind a userspace TCP/IP stack: the core
// listens on a loopback SOCKS inbound and tun2socks feeds it from the tun
// adapter.
package xray

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/netip"
	"slices"
	"strings"

	"verqis-service/internal/addrlist"
	"verqis-service/internal/geostore"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"
)

var (
	ErrInvalidConfig = errors.New("invalid config")
	ErrUnresolved    = errors.New("the server address could not be resolved")
)

const (
	protocolXray   = "xray"
	protocolSSXray = "ssxray"

	socksProtocol = "socks"
	inboundTag    = "socks-in"
	loopback      = "127.0.0.1"

	// xray-core rejects the browser user agent that older configs carry as a fingerprint.
	legacyFingerprint = "Mozilla/5.0"
	fingerprint       = "chrome"

	// DefaultMTU matches XRAY_DEFAULT_MTU of the Android module and changes with it.
	DefaultMTU = 1376
)

// Config is the document for xray-core and the values describing the tunnel
// around it.
type Config struct {
	Document []byte

	SocksListen   netip.Addr
	SocksPort     int
	SocksUser     string
	SocksPassword string

	// OutboundTags name the core's counters. Their sum is shown only in the proxy
	// mode, where no adapter carries the numbers.
	OutboundTags []string

	// InboundTag names the SOCKS inbound, whose counter is what applications
	// asked for: the remote outbounds count nothing until the server is dialled.
	InboundTag string

	// RemoteTags are the outbounds that reach a server. What comes back on them,
	// and on nothing else, says the server answers: the adapter also carries
	// what tun2socks answers on its own, and freedom what the network does.
	RemoteTags []string

	// TunnelTags are those of RemoteTags the session's own tunnel goes by. A selector's
	// server is not among them: it answers while the tunnel is dead.
	TunnelTags []string

	// Endpoint is the server's address. The document is rewritten to it, so the core
	// resolves nothing through its own tunnel.
	Endpoint netip.Addr

	// Endpoints are Endpoint and the other servers a balancer picks among.
	Endpoints []netip.Addr

	// Resolved are the addresses the document's server names were reached by, keyed in lower case.
	Resolved map[string]netip.Addr

	DNS []netip.Addr
	MTU uint32

	// Routes replace the split default when only chosen programs use the tunnel,
	// laid at RouteMetric so everyone else keeps the physical default.
	Routes      []netip.Prefix
	RouteMetric uint32

	// LocalRoutes are local-network bypass networks behind a gateway of their own.
	LocalRoutes []route.LocalRoute

	IPv6 IPv6Family

	// Hop raises a first hop the core dials its server through, once the way out
	// is known. Nil goes straight. The hop's server may be of another family than [Endpoint].
	Hop func(physical route.Physical) (Hop, error)

	// HopIdentity tells two documents going through the same first hop.
	HopIdentity []byte

	// Beside is the adapter of the other engine's session this one takes over from, zero for none.
	Beside uint64
}

// IPv6Family is the client's choice for the second family. The core is given
// no address of it, so carrying it is the exit's business, not the client's.
type IPv6Family int

const (
	// IPv6Refused reaches the adapter and is refused there, so an application
	// falls back to IPv4 rather than meet a reset after its handshake.
	IPv6Refused IPv6Family = iota
	IPv6Bypassed
	IPv6Tunneled
)

// IPv6FamilyOf reads `ipv6Mode`. Absent or unknown is refused, as on Android.
func IPv6FamilyOf(mode string) IPv6Family {
	switch mode {
	case "bypass":
		return IPv6Bypassed
	case "tunnel":
		return IPv6Tunneled
	default:
		return IPv6Refused
	}
}

// String is the client's word for the family, the one `ipv6Mode` carries.
func (f IPv6Family) String() string {
	switch f {
	case IPv6Bypassed:
		return "bypass"
	case IPv6Tunneled:
		return "tunnel"
	default:
		return "block"
	}
}

// SocksAddress is where the core listens and where tun2socks connects.
func (c *Config) SocksAddress() string {
	if c.SocksListen.IsValid() {
		return netip.AddrPortFrom(c.SocksListen, uint16(c.SocksPort)).String()
	}
	return fmt.Sprintf("%s:%d", loopback, c.SocksPort)
}

// ProxyURL is the tun2socks form of the same thing, credentials included.
func (c *Config) ProxyURL() string {
	return fmt.Sprintf(
		"socks5://%s:%s@%s",
		c.SocksUser, c.SocksPassword, c.SocksAddress(),
	)
}

// Params holds the impure steps, so the translation can be tested without a
// network, a socket or randomness.
type Params struct {
	// Context is the attempt the lookups and dials belong to, nil is [context.Background].
	Context context.Context

	FreePort func() (int, error)
	Secret   func(bytes int) (string, error)

	// Resolve runs before the tunnel exists, over the physical interface, and
	// answers the addresses to try in order.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)

	// Dial tells which of several addresses takes a connection.
	Dial Dial

	// ThroughEntry is a server reached through a first hop, about which a
	// direct dial says nothing: the first address is kept.
	ThroughEntry bool

	// Answering is the address that answered the client's probe, dialled in place of a
	// lookup. A document naming several servers ignores it.
	Answering netip.Addr

	// Resolved are the running session's [Config.Resolved], kept for the names it still dials, so
	// an outbound the change leaves alone stays as it runs.
	Resolved map[string]netip.Addr

	// Inbound, set in the proxy mode alone, replaces the random loopback port and
	// password with a stable port somebody types into a browser.
	Inbound *Inbound
}

// Inbound is the port the core listens on when something outside this process
// is going to use it.
type Inbound struct {
	Listen   netip.Addr
	Port     int
	User     string
	Password string
}

func (p Params) withDefaults() Params {
	if p.FreePort == nil {
		p.FreePort = freeLoopbackPort
	}
	if p.Secret == nil {
		p.Secret = randomSecret
	}
	if p.Dial == nil {
		p.Dial = (&net.Dialer{}).DialContext
	}
	if p.Context == nil {
		p.Context = context.Background()
	}
	return p
}

// Parse turns the tunnel channel's object into a runnable config, reading the
// document from `<proto>_config_data.config` as the Android module does.
func Parse(raw []byte, params Params) (*Config, error) {
	params = params.withDefaults()

	client, err := decode(raw)
	if err != nil {
		return nil, err
	}

	if params.Resolve == nil {
		named := jsondoc.Texts(client, "serverResolvers")
		params.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return route.ResolveServer(ctx, host, named)
		}
	}

	protocol := jsondoc.Text(client["protocol"])
	if protocol != protocolXray && protocol != protocolSSXray {
		return nil, fmt.Errorf("%w: protocol %q", ErrInvalidConfig, protocol)
	}

	data, ok := jsondoc.ProtocolData(client, protocol)
	if !ok {
		return nil, fmt.Errorf("%w: no %s_config_data", ErrInvalidConfig, protocol)
	}

	document, err := decode([]byte(jsondoc.Text(data["config"])))
	if err != nil {
		return nil, fmt.Errorf("%w: config is not a JSON document", ErrInvalidConfig)
	}
	if _, ok := document["outbounds"].([]any); !ok {
		return nil, fmt.Errorf("%w: no outbounds", ErrInvalidConfig)
	}
	credentials, err := chooseInbound(params)
	if err != nil {
		return nil, err
	}
	if err = sanitize(document, &credentials); err != nil {
		return nil, err
	}

	tags, remote := ensureCounters(document)
	inbound := tagInbound(document)
	if params.Inbound == nil {
		tags = nil
	}

	host := jsondoc.Text(client["hostName"])
	if host == "" {
		return nil, fmt.Errorf("%w: no hostName", ErrInvalidConfig)
	}
	// Host names are compared case-insensitively so a second spelling is not looked up again.
	names := []string{host}
	for _, name := range serverAddresses(document) {
		_, err := netip.ParseAddr(name)
		named := slices.ContainsFunc(names, func(known string) bool { return strings.EqualFold(known, name) })
		if err != nil && !named {
			names = append(names, name)
		}
	}
	dial := params.Dial
	if params.ThroughEntry {
		dial = nil
	}
	chosen := reachAll(params.Context, document, names, keptFor(params.Resolved, answeredFor(names, params)), dial)
	if !chosen[0].IsValid() {
		return nil, ErrUnresolved
	}
	resolved := make(map[string]netip.Addr, len(names))
	addresses := make(map[string]netip.Addr, len(names))
	for index, name := range names {
		if !chosen[index].IsValid() {
			// The core resolves it itself.
			logging.Printf("xray: a server the balancer picks among did not resolve")
			continue
		}
		resolved[strings.ToLower(name)] = chosen[index]
		addresses[name] = chosen[index]
	}
	rewriteServerAddresses(document, addresses)
	endpoints := []netip.Addr{chosen[0]}
	for _, name := range serverAddresses(document) {
		if address, err := netip.ParseAddr(name); err == nil && !slices.Contains(endpoints, address) {
			endpoints = append(endpoints, address)
		}
	}

	encoded, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}

	return &Config{
		Document:      encoded,
		SocksListen:   credentials.listen,
		SocksPort:     credentials.port,
		SocksUser:     credentials.user,
		SocksPassword: credentials.password,
		OutboundTags:  tags,
		InboundTag:    inbound,
		RemoteTags:    remote,
		TunnelTags:    tunnelTags(jsondoc.Texts(data, "tunnelOutbounds"), remote),
		Endpoint:      chosen[0],
		Endpoints:     endpoints,
		Resolved:      resolved,
		DNS: addrlist.Parse([]string{
			jsondoc.Text(client["dns1"]),
			jsondoc.Text(client["dns2"]),
		}),
		MTU:  mtu(jsondoc.Text(client["mtu"])),
		IPv6: IPv6FamilyOf(jsondoc.Text(client["ipv6Mode"])),
	}, nil
}

// answeredFor is [Params.Resolve] with the server's one name answered by
// [Params.Answering].
func answeredFor(names []string, params Params) func(context.Context, string) ([]netip.Addr, error) {
	if !params.Answering.IsValid() {
		return params.Resolve
	}
	var named []string
	for _, name := range names {
		if _, err := netip.ParseAddr(name); err != nil {
			named = append(named, name)
		}
	}
	if len(named) != 1 {
		logging.Printf("xray: the document names %d servers, so the address that answered the client is not used", len(named))
		return params.Resolve
	}
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		if strings.EqualFold(host, named[0]) {
			return []netip.Addr{params.Answering}, nil
		}
		return params.Resolve(ctx, host)
	}
}

// keptFor answers a name of [resolved] with its address alone, which no dial is made to choose.
func keptFor(
	resolved map[string]netip.Addr, resolve func(context.Context, string) ([]netip.Addr, error),
) func(context.Context, string) ([]netip.Addr, error) {
	if len(resolved) == 0 {
		return resolve
	}
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		if address, kept := resolved[strings.ToLower(host)]; kept {
			return []netip.Addr{address}, nil
		}
		return resolve(ctx, host)
	}
}

type inboundCredentials struct {
	listen   netip.Addr
	port     int
	user     string
	password string
}

// sanitize applies what the Android module does to the same document and
// refuses tables the core would open as LocalSystem. A nil chosen drops every
// inbound, for the probe that dials the core's dispatcher.
func sanitize(document map[string]any, chosen *inboundCredentials) error {
	keepKnownSections(document)
	if err := refuseForeignTables(document); err != nil {
		return err
	}
	if chosen == nil {
		delete(document, "inbounds")
	} else if err := replaceInbounds(document, *chosen); err != nil {
		return err
	}
	quieten(document)
	dropFilePaths(document)
	patch(document)
	return nil
}

// keptSections are what a client config may carry. The rest is dropped: any
// user can write to the pipe, and the core reads `env` as a LocalSystem
// environment and `geodata` as a scheduled download.
var keptSections = map[string]bool{
	"log":       true,
	"dns":       true,
	"fakeDns":   true,
	"routing":   true,
	"inbounds":  true,
	"outbounds": true,
	"policy":    true,
	"stats":     true,
	// A balancer that picks by measurement reads them.
	"observatory":      true,
	"burstObservatory": true,
}

func keepKnownSections(document map[string]any) {
	for key := range document {
		if !keptSections[key] {
			delete(document, key)
		}
	}
}

// chooseInbound never keeps the document's account, whose password its author
// knows.
func chooseInbound(params Params) (inboundCredentials, error) {
	if params.Inbound != nil {
		chosen := inboundCredentials{
			listen:   params.Inbound.Listen,
			port:     params.Inbound.Port,
			user:     params.Inbound.User,
			password: params.Inbound.Password,
		}
		if chosen.user == "" || chosen.password == "" {
			return inboundCredentials{}, fmt.Errorf("%w: the socks inbound has no account", ErrInvalidConfig)
		}
		return chosen, nil
	}

	chosen := inboundCredentials{listen: netip.MustParseAddr(loopback)}
	var err error
	if chosen.port, err = params.FreePort(); err != nil {
		return inboundCredentials{}, err
	}
	if chosen.user, err = params.Secret(8); err != nil {
		return inboundCredentials{}, err
	}
	if chosen.password, err = params.Secret(16); err != nil {
		return inboundCredentials{}, err
	}
	return chosen, nil
}

// replaceInbounds leaves one password-protected SOCKS inbound, since any other could open a port to the network.
func replaceInbounds(document map[string]any, chosen inboundCredentials) error {
	var source map[string]any
	for _, entry := range list(document["inbounds"]) {
		inbound, ok := entry.(map[string]any)
		if ok && strings.EqualFold(jsondoc.Text(inbound["protocol"]), socksProtocol) {
			source = inbound
			break
		}
	}
	if source == nil {
		return fmt.Errorf("%w: no socks inbound", ErrInvalidConfig)
	}

	settings, ok := source["settings"].(map[string]any)
	if !ok {
		settings = map[string]any{}
	}
	settings["auth"] = "password"
	settings["accounts"] = []any{map[string]any{"user": chosen.user, "pass": chosen.password}}
	// The core refuses UDP ASSOCIATE without it, and tun2socks sends every datagram that way.
	settings["udp"] = true

	inbound := map[string]any{
		"protocol": socksProtocol,
		"listen":   chosen.listen.String(),
		"port":     json.Number(fmt.Sprint(chosen.port)),
		"settings": settings,
	}
	// Routing rules match on the sniffed name and the inbound tag.
	if sniffing, ok := source["sniffing"].(map[string]any); ok {
		inbound["sniffing"] = sniffing
	}
	if tag := jsondoc.Text(source["tag"]); tag != "" {
		inbound["tag"] = tag
	}
	document["inbounds"] = []any{inbound}
	return nil
}

// ensureCounters makes the core count each outbound and tags the ones without a tag.
func ensureCounters(document map[string]any) (tags, remote []string) {
	outbounds := list(document["outbounds"])
	tags = make([]string, 0, len(outbounds))
	for index, entry := range outbounds {
		outbound, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		tag := jsondoc.Text(outbound["tag"])
		if tag == "" {
			tag = fmt.Sprintf("outbound-%d", index)
			outbound["tag"] = tag
		}
		tags = append(tags, tag)
		if !localProtocols[strings.ToLower(jsondoc.Text(outbound["protocol"]))] {
			remote = append(remote, tag)
		}
	}
	if len(tags) == 0 {
		return nil, nil
	}
	// What another outbound goes through carries its bytes again.
	through := dialledThrough(outbounds)
	remote = slices.DeleteFunc(remote, func(tag string) bool { return slices.Contains(through, tag) })
	if _, ok := document["stats"].(map[string]any); !ok {
		document["stats"] = map[string]any{}
	}
	policy, ok := document["policy"].(map[string]any)
	if !ok {
		policy = map[string]any{}
		document["policy"] = policy
	}
	system, ok := policy["system"].(map[string]any)
	if !ok {
		system = map[string]any{}
		policy["system"] = system
	}
	system["statsOutboundUplink"] = true
	system["statsOutboundDownlink"] = true
	system["statsInboundUplink"] = true
	return tags, remote
}

// dialledThrough are the tags other outbounds reach their servers by: the
// servers of a chain before the last.
func dialledThrough(outbounds []any) []string {
	var tags []string
	for _, entry := range outbounds {
		outbound, _ := entry.(map[string]any)
		stream, _ := outbound["streamSettings"].(map[string]any)
		sockopt, _ := stream["sockopt"].(map[string]any)
		if tag := jsondoc.Text(sockopt["dialerProxy"]); tag != "" {
			tags = append(tags, tag)
		}
	}
	return tags
}

// tunnelTags are the [named] of [remote], or all of it under a client that names none.
func tunnelTags(named, remote []string) []string {
	var tunnel []string
	for _, tag := range remote {
		if slices.Contains(named, tag) {
			tunnel = append(tunnel, tag)
		}
	}
	if len(tunnel) == 0 {
		return remote
	}
	return tunnel
}

// tagInbound names the one inbound the sanitizer left, for its counter.
func tagInbound(document map[string]any) string {
	for _, entry := range list(document["inbounds"]) {
		inbound, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if jsondoc.Text(inbound["tag"]) == "" {
			inbound["tag"] = inboundTag
		}
		return jsondoc.Text(inbound["tag"])
	}
	return ""
}

// localProtocols are outbounds that end on this machine or in the network
// under the tunnel, never at the server.
var localProtocols = map[string]bool{
	"freedom":   true,
	"blackhole": true,
	"dns":       true,
	"loopback":  true,
}

// filePathKeys name files the core would open as LocalSystem: the certificate
// pair goes to the document's server, and masterKeyLog collects TLS secrets.
var filePathKeys = []string{"certificateFile", "keyFile", "masterKeyLog"}

func dropFilePaths(document map[string]any) {
	walk(document, func(node map[string]any) {
		for _, key := range filePathKeys {
			delete(node, key)
		}
	})
}

// tablePrefixes are the core's spellings of a rule read from a named file.
var tablePrefixes = []string{"ext:", "ext-ip:", "ext-domain:", "ext-site:"}

// refuseForeignTables admits only the device's tables and a provider's under
// [geostore.ExtraDirectoryName], since the core joins the name to its asset
// location. Keys are read too, as `dns.hosts` takes rules for keys.
func refuseForeignTables(document map[string]any) error {
	var refused error
	eachText(document, func(text string) {
		if refused != nil {
			return
		}
		if file, named := tableFileOf(text); named && !admittedTable(file) {
			refused = fmt.Errorf("%w: a rule names the table %q", ErrInvalidConfig, file)
		}
	})
	return refused
}

// tableFileOf reads a rule the way the core's parser does: reversals first, then
// the prefix, then the file up to the first colon.
func tableFileOf(rule string) (string, bool) {
	rule = strings.TrimLeft(rule, "!")
	for _, prefix := range tablePrefixes {
		if rest, found := strings.CutPrefix(rule, prefix); found {
			file, _, _ := strings.Cut(rest, ":")
			return file, true
		}
	}
	return "", false
}

func admittedTable(file string) bool {
	if file == geostore.GeoipName || file == geostore.GeositeName {
		return true
	}
	name, found := strings.CutPrefix(file, "../"+geostore.ExtraDirectoryName+"/")
	if !found {
		return false
	}
	_, wellFormed := geostore.ExtraTableOf(name)
	return wellFormed
}

func eachText(value any, visit func(string)) {
	switch node := value.(type) {
	case string:
		visit(node)
	case map[string]any:
		for key, child := range node {
			visit(key)
			eachText(child, visit)
		}
	case []any:
		for _, child := range node {
			eachText(child, visit)
		}
	}
}

func walk(value any, visit func(map[string]any)) {
	switch node := value.(type) {
	case map[string]any:
		visit(node)
		for _, child := range node {
			walk(child, visit)
		}
	case []any:
		for _, child := range node {
			walk(child, visit)
		}
	}
}

func list(value any) []any {
	entries, _ := value.([]any)
	return entries
}

// quieten turns both logs off: the access log records destinations, and the
// error log is a path the core writes as LocalSystem. The level stays the
// config's.
func quieten(document map[string]any) {
	log, ok := document["log"].(map[string]any)
	if !ok {
		log = map[string]any{}
		document["log"] = log
	}
	log["access"] = "none"
	log["error"] = "none"
}

// patch applies the original's fix for configs saved by older clients.
func patch(document map[string]any) {
	walk(document, func(node map[string]any) {
		if jsondoc.Text(node["fingerprint"]) == legacyFingerprint {
			node["fingerprint"] = fingerprint
		}
	})
}

// outboundSettings yields each outbound with its settings, where every one
// names its server by `address`: the client flattens `vnext` and `servers`
// before a document gets here.
func outboundSettings(document map[string]any) iter.Seq2[map[string]any, map[string]any] {
	return func(yield func(map[string]any, map[string]any) bool) {
		for _, entry := range list(document["outbounds"]) {
			outbound, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			settings, ok := outbound["settings"].(map[string]any)
			if !ok {
				continue
			}
			if !yield(outbound, settings) {
				return
			}
		}
	}
}

// serverAddresses are what rewriteServerAddresses reads, of the outbounds that
// reach a server, each once.
func serverAddresses(document map[string]any) []string {
	var addresses []string
	for outbound, settings := range outboundSettings(document) {
		if localProtocols[strings.ToLower(jsondoc.Text(outbound["protocol"]))] {
			continue
		}
		address := jsondoc.Text(settings["address"])
		if address != "" && !slices.Contains(addresses, address) {
			addresses = append(addresses, address)
		}
	}
	return addresses
}

// rewriteServerAddresses puts in the address of each host name of [addresses],
// field by field, because a text replace would also rewrite a Reality serverName.
func rewriteServerAddresses(document map[string]any, addresses map[string]netip.Addr) {
	// A host name has no case, and the spelling looked up is the one kept for TLS.
	spelled := make(map[string]string, len(addresses))
	for name := range addresses {
		spelled[strings.ToLower(name)] = name
	}
	for outbound, settings := range outboundSettings(document) {
		host, known := spelled[strings.ToLower(jsondoc.Text(settings["address"]))]
		if !known {
			continue
		}
		address := addresses[host].String()
		if host == address {
			continue
		}
		settings["address"] = address
		keepServerName(outbound, host)
	}
}

// plainNames are the transports that send the server's name without TLS: an
// HTTP Host header, or the authority of gRPC.
var plainNames = map[string][2]string{
	"ws":          {"wsSettings", "host"},
	"websocket":   {"wsSettings", "host"},
	"httpupgrade": {"httpupgradeSettings", "host"},
	"xhttp":       {"xhttpSettings", "host"},
	"splithttp":   {"splithttpSettings", "host"},
	"grpc":        {"grpcSettings", "authority"},
}

// keepServerName writes the host name into an empty TLS or Reality serverName,
// HTTP Host or gRPC authority, which the core would fill with the rewritten address.
func keepServerName(outbound map[string]any, host string) {
	stream, ok := outbound["streamSettings"].(map[string]any)
	if !ok {
		return
	}
	switch jsondoc.Text(stream["security"]) {
	case "tls":
		fillName(stream, "tlsSettings", "serverName", host)
	case "reality":
		fillName(stream, "realitySettings", "serverName", host)
	case "", "none":
		if name, ok := plainNames[jsondoc.Text(stream["network"])]; ok {
			fillName(stream, name[0], name[1], host)
		}
	}
}

func fillName(stream map[string]any, section, field, host string) {
	settings, ok := stream[section].(map[string]any)
	if !ok {
		settings = map[string]any{}
		stream[section] = settings
	}
	if jsondoc.Text(settings[field]) == "" {
		settings[field] = host
	}
}

func decode(raw []byte) (map[string]any, error) {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return nil, ErrInvalidConfig
	}
	return document, nil
}

func mtu(value string) uint32 {
	var parsed uint32
	if _, err := fmt.Sscanf(value, "%d", &parsed); err != nil || parsed == 0 {
		return DefaultMTU
	}
	return parsed
}

func freeLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp", loopback+":0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

func randomSecret(size int) (string, error) {
	buffer := make([]byte, size)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return hex.EncodeToString(buffer), nil
}
