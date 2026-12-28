package zapret

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	payloadRandom = "random"
	payloadZero   = "zero"
	payloadQuic   = "quic"
	payloadCopy   = "copy"

	maxDatagram = 1500

	// A decoy must pass the censor and die before the server, so one hop is too few.
	defaultHops = 8

	// zapret2's autottl: one hop short of the measured path, within 3 to 20.
	estimatedHops = "-1,3-20"

	// RFC 9000 §14.1: the size of a decoy where the real datagram's is unknown.
	initialSize = 1200

	// The option file is read into a buffer of this size, headed by a fake argv[0].
	optionFileLimit = 16384 - 3

	// RunDirectory sits beside the version directory, which is winws2's working directory.
	RunDirectory = "run"
	runPrefix    = "../" + RunDirectory + "/"

	Queue = 0x5656

	// SandboxUser is the uid and gid nfqws2 drops to before any Lua runs, its own
	// default spelled out so the run directory can be given to it.
	SandboxUser = 0x7FFFFFFF

	// DesyncMark is on every packet nfqws2 sends itself.
	DesyncMark = 0x40000000
)

// Target is the program a run is written for: both read the same profiles,
// and each captures its own way.
type Target int

const (
	Winws2 Target = iota

	// Nfqws2 names its files from the run directory, where its Lua may read.
	Nfqws2
)

func (t Target) runPrefix() string {
	if t == Nfqws2 {
		return ""
	}
	return runPrefix
}

var (
	ErrNoInterface    = errors.New("no network interface to bypass on")
	ErrOptionsTooLong = errors.New("the options do not fit winws2's option file")
)

// contentPayloads maps the client's content names to zapret2's payload types
// and flow protocols.
var contentPayloads = map[string]struct{ payload, protocol, capture string }{
	"stun": {"stun", "stun", stunCapture},
	"discord": {
		"discord_ip_discovery", "discord", discordCapture,
	},
	"quic": {"quic_initial", "quic", quicCapture},
}

// From zapret2's init.d/windivert.filter.examples: the constructor captures
// ports, and these datagrams go to ports nobody can list.
const (
	stunCapture = `outbound and udp.PayloadLength>=20 and ` +
		`udp.Payload32[1]=0x2112A442 and udp.Payload[0]<0x40`
	discordCapture = `outbound and ip and ` +
		`(udp.DstPort>=50000 and udp.DstPort<=50099 or udp.DstPort>=19294 and udp.DstPort<=19344) and ` +
		`udp.PayloadLength=74 and udp.Payload32[0]=0x00010046 and ` +
		`udp.Payload32[2]=0 and udp.Payload32[3]=0 and udp.Payload32[4]=0 and ` +
		`udp.Payload32[5]=0 and udp.Payload32[6]=0 and udp.Payload32[7]=0 and ` +
		`udp.Payload32[8]=0 and udp.Payload32[9]=0 and udp.Payload32[10]=0 and ` +
		`udp.Payload32[11]=0 and udp.Payload32[12]=0 and udp.Payload32[13]=0 and ` +
		`udp.Payload32[14]=0 and udp.Payload32[15]=0 and udp.Payload32[16]=0 and ` +
		`udp.Payload32[17]=0`
	// QUIC v1 Initial and v2 (RFC 9369: version 0x6b3343cf, Initial type 0b01).
	quicCapture = `outbound and udp.PayloadLength>=256 and (` +
		`(udp.Payload[0]>=0xC0 and udp.Payload[0]<0xD0 and ` +
		`udp.Payload[1]=0 and udp.Payload16[1]=0 and udp.Payload[4]=1) or ` +
		`(udp.Payload[0]>=0xD0 and udp.Payload[0]<0xE0 and ` +
		`udp.Payload[1]=0x6B and udp.Payload[2]=0x33 and udp.Payload[3]=0x43 and udp.Payload[4]=0xCF))`
)

// Environment is what the machine adds to a plan: the interfaces the traffic
// past the tunnel leaves by, and the addresses of the session's own server,
// whose packets must not take a detour through user space.
type Environment struct {
	Interfaces []uint32
	Exclude    []netip.Addr

	// Only narrows the capture to these peers, for a probe of one name.
	Only []netip.Addr
}

// Invocation is one run: the option file's arguments, the files they name,
// keyed by their name inside the run directory, and what is to be captured.
type Invocation struct {
	Options []string
	Files   map[string][]byte
	Capture Capture
}

// Capture is what a run is handed: outbound packets on these interfaces, to
// these ports or of these contents, and the SYN-ACK answering each TCP one,
// whose TTL tells how far the server is. Nothing to or from Exclude.
type Capture struct {
	TCPPorts   []string
	UDPPorts   []string
	Content    []string
	Interfaces []uint32
	Exclude    []netip.Addr
	Only       []netip.Addr
}

// OptionFile is the text winws2 splits with wordexp: every argument quoted, so
// nothing in it is expanded.
func (i Invocation) OptionFile() ([]byte, error) {
	quoted := make([]string, len(i.Options))
	for index, option := range i.Options {
		quoted[index] = "'" + strings.ReplaceAll(option, "'", `'\''`) + "'"
	}
	text := strings.Join(quoted, " ")
	if len(text) > optionFileLimit {
		return nil, ErrOptionsTooLong
	}
	return []byte(text), nil
}

// Build turns a plan into a run of [target], with [random] filling random decoys.
func Build(plan Plan, environment Environment, random io.Reader, target Target) (Invocation, error) {
	filter, err := captureFilter(environment)
	if err != nil {
		return Invocation{}, err
	}
	builder := &builder{files: map[string][]byte{}, random: random, prefix: target.runPrefix()}

	var profiles [][]string
	tcpCapture, udpCapture := standardTCPPorts, standardUDPPorts
	for index, profile := range plan.ordered() {
		if !profile.asks() {
			continue
		}
		number := len(profiles) + 1
		tcp, udp := profile.TCPPorts, profile.UDPPorts
		if index >= len(plan.Flows) {
			tcp = unique(slices.Concat(standardTCPPorts, tcp))
			udp = unique(slices.Concat(standardUDPPorts, udp))
		}
		tcpCapture = unique(slices.Concat(tcpCapture, tcp))
		udpCapture = unique(slices.Concat(udpCapture, udp))
		// winws2 denies a protocol left without a filter beside one that has it.
		var options []string
		if len(tcp) > 0 {
			options = append(options, "--filter-tcp="+strings.Join(tcp, ","))
		}
		if len(udp) > 0 {
			options = append(options, "--filter-udp="+strings.Join(udp, ","))
		}
		if !profile.All {
			hosts := builder.list(fmt.Sprintf("hosts-%d.txt", number), profile.Names)
			options = append(options, "--hostlist="+builder.prefix+hosts)
		}
		if len(profile.Excluded) > 0 {
			excluded := builder.list(fmt.Sprintf("excluded-%d.txt", number), profile.Excluded)
			options = append(options, "--hostlist-exclude="+builder.prefix+excluded)
		}
		if len(profile.Arguments) > 0 {
			options = append(options, profile.Arguments...)
		} else {
			desync, err := builder.desync(profile.Strategy)
			if err != nil {
				return Invocation{}, err
			}
			options = append(options, desync...)
		}
		profiles = append(profiles, options)
	}

	var captures, contents []string
	for _, content := range plan.Content {
		known := contentPayloads[content.Match]
		decoy, err := builder.datagram(content.Strategy.Datagram.Fake)
		if err != nil {
			return Invocation{}, err
		}
		if decoy == "" {
			continue
		}
		captures = append(captures, known.capture)
		contents = append(contents, content.Match)
		profiles = append(profiles, []string{
			"--filter-udp=*",
			"--filter-l7=" + known.protocol,
			"--payload=" + known.payload,
			decoy,
		})
	}

	var options []string
	if target == Nfqws2 {
		options = append(options,
			fmt.Sprintf("--qnum=%d", Queue),
			fmt.Sprintf("--uid=%d:%d", SandboxUser, SandboxUser),
			fmt.Sprintf("--fwmark=%#x", DesyncMark),
			// A packet nfqws2 makes would follow its mark into the tunnel.
			"--bind-fix4", "--bind-fix6",
		)
	}
	options = append(options,
		"--lua-init=@lua/zapret-lib.lua",
		"--lua-init=@lua/zapret-antidpi.lua",
		"--lua-init=@lua/zapret-auto.lua",
		"--blob="+quicBlob+":@files/quic_initial_www_google_com.bin",
	)
	options = append(options, builder.blobs...)
	if target == Winws2 {
		// The constructor adds these ports' inbound SYN-ACK, which the hop estimate reads.
		options = append(options,
			"--wf-tcp-out="+strings.Join(tcpCapture, ","),
			"--wf-udp-out="+strings.Join(udpCapture, ","),
		)
		for _, capture := range unique(captures) {
			options = append(options, "--wf-raw-part="+capture)
		}
		options = append(options, "--wf-raw-filter="+filter)
	}
	for index, profile := range profiles {
		if index > 0 {
			options = append(options, "--new")
		}
		options = append(options, profile...)
	}
	return Invocation{
		Options: options,
		Files:   builder.files,
		Capture: Capture{
			TCPPorts:   tcpCapture,
			UDPPorts:   udpCapture,
			Content:    unique(contents),
			Interfaces: interfacesOf(environment),
			Exclude:    environment.Exclude,
			Only:       environment.Only,
		},
	}, nil
}

const quicBlob = "quic_google"

var (
	standardTCPPorts = []string{"80", "443"}
	standardUDPPorts = []string{"443"}
)

type builder struct {
	files  map[string][]byte
	blobs  []string
	random io.Reader
	prefix string
}

func (b *builder) desync(strategy Strategy) ([]string, error) {
	var options []string
	if stream := streamDesync(strategy.TLS, "fake_default_tls", true); len(stream) > 0 {
		options = append(options, "--payload=tls_client_hello")
		options = append(options, stream...)
	}
	if stream := streamDesync(strategy.HTTP, "fake_default_http", false); len(stream) > 0 {
		options = append(options, "--payload=http_req")
		options = append(options, stream...)
	}
	if strategy.BlockQuic {
		return append(options, "--payload=quic_initial", "--lua-desync=drop"), nil
	}
	decoy, err := b.datagram(strategy.Datagram.Fake)
	if err != nil {
		return nil, err
	}
	if decoy != "" {
		options = append(options, "--payload=quic_initial", decoy)
	}
	return options, nil
}

// streamDesync writes the decoy as its own packet ahead of the cut: zapret2
// sends fakes beside the stream rather than in place of its first piece.
func streamDesync(stream Stream, blob string, tls bool) []string {
	var options []string
	if stream.Fake {
		fake := "--lua-desync=fake:blob=" + blob
		if tls {
			fake += ":tls_mod=" + tlsMods(stream)
		}
		options = append(options, fake+hopLimits(stream.FakeHops))
	}
	if len(stream.Split) > 0 {
		function := "multisplit"
		if stream.Disorder {
			function = "multidisorder"
		}
		options = append(options, "--lua-desync="+function+":pos="+strings.Join(stream.Split, ","))
	}
	return options
}

func tlsMods(stream Stream) string {
	var mods []string
	if stream.FakeRandomize {
		mods = append(mods, "rnd", "dupsid")
	}
	if stream.FakeName != "" {
		mods = append(mods, "sni="+stream.FakeName)
	} else {
		mods = append(mods, "rndsni")
	}
	return strings.Join(mods, ",")
}

// hopLimits is a fixed limit, or for zero the estimate, which falls back to
// [defaultHops] for a flow whose server has not answered yet.
func hopLimits(hops int) string {
	if hops == 0 {
		return ":ip_autottl=" + estimatedHops + ":ip6_autottl=" + estimatedHops + fixedHops(defaultHops)
	}
	return fixedHops(hops)
}

func fixedHops(hops int) string {
	limit := strconv.Itoa(hops)
	return ":ip_ttl=" + limit + ":ip6_ttl=" + limit
}

// datagram answers the instance that sends the decoy, or "" for none: a copy
// of the real datagram cannot be named before it exists.
func (b *builder) datagram(fake *Fake) (string, error) {
	if fake == nil {
		return "", nil
	}
	var blob string
	switch fake.Payload {
	case payloadCopy:
		return "", nil
	case payloadQuic:
		blob = quicBlob
	case payloadZero:
		blob = b.blob(make([]byte, sizeOf(fake)))
	case payloadRandom, "":
		bytes := make([]byte, sizeOf(fake))
		if _, err := io.ReadFull(b.random, bytes); err != nil {
			return "", err
		}
		blob = b.blob(bytes)
	default:
		bytes, err := decodeHex(fake.Payload)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidPlan, err)
		}
		blob = b.blob(bytes)
	}
	repeats := max(fake.Repeats, 1)
	return fmt.Sprintf("--lua-desync=fake:blob=%s:repeats=%d%s", blob, repeats, hopLimits(fake.Hops)), nil
}

func sizeOf(fake *Fake) int {
	if fake.Length > 0 {
		return fake.Length
	}
	return initialSize
}

func (b *builder) list(file string, names []string) string {
	b.files[file] = []byte(strings.Join(names, "\n") + "\n")
	return file
}

// blob keeps the bytes in a file of the run rather than as hex in the option
// file, which has a hard size.
func (b *builder) blob(content []byte) string {
	name := fmt.Sprintf("decoy_%d", len(b.blobs)+1)
	file := name + ".bin"
	b.files[file] = content
	b.blobs = append(b.blobs, "--blob="+name+":@"+b.prefix+file)
	return name
}

// interfacesOf are the interfaces under the tunnel, each once: the tunnel's own
// adapter carries what must stay untouched.
func interfacesOf(environment Environment) []uint32 {
	return CaptureInterfaces(environment.Interfaces)
}

// CaptureInterfaces is the set a run captures on, in one order: a family
// gaining or losing its route over the same adapter does not change it.
func CaptureInterfaces(indexes []uint32) []uint32 {
	var interfaces []uint32
	for _, index := range indexes {
		if index != 0 {
			interfaces = append(interfaces, index)
		}
	}
	slices.Sort(interfaces)
	return slices.Compact(interfaces)
}

// captureFilter keeps winws2 to the interfaces under the tunnel.
func captureFilter(environment Environment) (string, error) {
	var interfaces []string
	for _, index := range interfacesOf(environment) {
		interfaces = append(interfaces, fmt.Sprintf("ifIdx == %d", index))
	}
	if len(interfaces) == 0 {
		return "", ErrNoInterface
	}
	filter := "(" + strings.Join(interfaces, " or ") + ")"

	if only := peers(environment.Only); len(only) > 0 {
		filter += " and (" + strings.Join(only, " or ") + ")"
	}
	if excluded := peers(environment.Exclude); len(excluded) > 0 {
		filter += " and not (" + strings.Join(excluded, " or ") + ")"
	}
	return filter, nil
}

// peers matches packets to or from each address.
func peers(addresses []netip.Addr) []string {
	var clauses []string
	for _, address := range addresses {
		address = address.Unmap()
		if !address.IsValid() {
			continue
		}
		family := "ip"
		if address.Is6() {
			family = "ipv6"
		}
		clauses = append(clauses,
			fmt.Sprintf("%s.DstAddr == %s", family, address),
			fmt.Sprintf("%s.SrcAddr == %s", family, address),
		)
	}
	return unique(clauses)
}

func unique(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := values[:0:0]
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}
