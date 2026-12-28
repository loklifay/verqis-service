package killswitch

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"go4.org/netipx"
	"golang.org/x/sys/unix"

	"verqis-service/internal/flowcond"
	"verqis-service/internal/route"
)

// Every set is a chain pair in one table of our own. A packet passes only when every base
// chain on its hook accepts it, as a block in one WFP sublayer beats a permit in another.
// Rules go in by weight, highest first. Established flows pass first, as WFP judges a connection once.
const nftTable = "verqis"

// nftMatch is one planned filter's conditions: the lists are ORed, the fields
// ANDed, as WFP reads conditions on one field and on several.
type nftMatch struct {
	loopback  bool
	ifindex   uint32
	own       bool
	protocols []byte

	// mark is what the split by application put on its programs' sockets.
	mark uint32

	sourcePorts      []uint16
	destinationPorts []uint16

	// destinationRanges are ORed with [nftMatch.destinationPorts].
	destinationRanges []flowcond.Range

	// remote and local are the far and the near address of the flow.
	remote []netip.Prefix
	local  []netip.Prefix

	icmpType int
}

type nftRule struct {
	inbound bool
	family  dnsFamily
	weight  uint8
	permit  bool
	match   nftMatch
}

func hostPrefixes(addresses ...netip.Addr) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(addresses))
	for _, address := range addresses {
		if address.IsValid() {
			prefixes = append(prefixes, netip.PrefixFrom(address, address.BitLen()))
		}
	}
	return prefixes
}

// fromBlock reads a kill switch, gate or refusal filter as rules.
func fromBlock(planned blockFilter) (nftRule, bool) {
	rule := nftRule{
		inbound: planned.Inbound,
		family:  planned.Family,
		weight:  planned.Weight,
		permit:  planned.Permit,
		match:   nftMatch{icmpType: -1},
	}
	switch planned.Match {
	case matchEverything:
	case matchOwnService:
		rule.match.own = true
	case matchLocalTraffic:
		rule.match.loopback = true
	case matchTunnel:
		rule.match.ifindex = uint32(planned.Tunnel)
	case matchNetwork:
		rule.match.remote = planned.Networks
	case matchHeldNetwork:
		rule.match.remote = planned.Networks
		rule.match.protocols = planned.When.Protocols()
		rule.match.destinationRanges = planned.When.Ranges()
	case matchDHCP:
		rule.match.protocols = []byte{unix.IPPROTO_UDP}
		if planned.Inbound {
			rule.match.sourcePorts = []uint16{dhcpServerPort}
			rule.match.destinationPorts = []uint16{dhcpClientPort}
		} else {
			rule.match.sourcePorts = []uint16{dhcpClientPort}
			rule.match.destinationPorts = []uint16{dhcpServerPort}
		}
	case matchDHCPServer:
		rule.match.protocols = []byte{unix.IPPROTO_UDP}
		if planned.Inbound {
			rule.match.sourcePorts = []uint16{dhcpClientPort}
			rule.match.destinationPorts = []uint16{dhcpServerPort}
		} else {
			rule.match.sourcePorts = []uint16{dhcpServerPort}
			rule.match.destinationPorts = []uint16{dhcpClientPort}
		}
	case matchResolver:
		rule.match.protocols = []byte{unix.IPPROTO_UDP, unix.IPPROTO_TCP}
		rule.match.destinationPorts = []uint16{dnsPort, dnsOverTLSPort}
		rule.match.remote = hostPrefixes(planned.Resolver)
	case matchNDP:
		rule.match.protocols = []byte{unix.IPPROTO_ICMPV6}
		rule.match.icmpType = int(planned.ICMPType)
		rule.match.remote = planned.Networks
	case matchDHCPv6:
		rule.match.protocols = []byte{unix.IPPROTO_UDP}
		rule.match.local = []netip.Prefix{linkLocalV6}
		if planned.Inbound {
			rule.match.sourcePorts = []uint16{dhcpV6ServerPort}
			rule.match.destinationPorts = []uint16{dhcpV6ClientPort}
			rule.match.remote = []netip.Prefix{linkLocalV6}
		} else {
			rule.match.sourcePorts = []uint16{dhcpV6ClientPort}
			rule.match.destinationPorts = []uint16{dhcpV6ServerPort}
			rule.match.remote = hostPrefixes(dhcpV6LinkLocal, dhcpV6SiteLocal)
		}
	case matchLocalPorts:
		rule.match.protocols = []byte{unix.IPPROTO_TCP}
		rule.match.destinationPorts = planned.Ports
	case matchDiscovery:
		rule.match.ifindex = uint32(planned.Tunnel)
		rule.match.protocols = []byte{unix.IPPROTO_UDP}
		rule.match.remote = planned.Networks
	case matchContainers:
		// Compartments are Windows' alone, a permit without its condition would open everything.
		return nftRule{}, false
	case matchChosen:
		// The chosen programs are known by the mark on what they send, an inbound packet carries none.
		if planned.Inbound {
			return nftRule{}, false
		}
		rule.match.mark = route.ChosenMark
	}
	if len(planned.Blocked) > 0 {
		// An inbound packet carries no mark, the answer to it is what stops.
		if planned.Inbound {
			return nftRule{}, false
		}
		rule.match.mark = route.BlockedMark
	}
	return rule, true
}

// fromDNS reads a DNS guard filter as rules: each port on both protocols.
func fromDNS(planned dnsFilter) nftRule {
	rule := nftRule{
		family: planned.Family,
		weight: planned.Weight,
		permit: planned.Permit,
		match: nftMatch{
			icmpType:         -1,
			protocols:        []byte{unix.IPPROTO_UDP, unix.IPPROTO_TCP},
			destinationPorts: planned.Ports,
		},
	}
	switch planned.Match {
	case matchResolvers, matchEncrypted, matchExceptions:
		rule.match.remote = hostPrefixes(planned.Resolvers...)
	case matchLoopback:
		rule.match.loopback = true
	case matchOwnProcess:
		rule.match.own = true
	case matchOwnUpstream:
		rule.match.own = true
		rule.match.remote = hostPrefixes(planned.Resolvers...)
	case matchAnything:
	}
	return rule
}

// nftSet is one named pair of chains and what it last installed.
type nftSet struct {
	name string

	// everyPacket judges a flow open before the set too, where WFP would authorize it again.
	everyPacket bool

	// counted puts a counter on every drop, which [nftSet.dropped] reads.
	counted bool

	// laying orders the set going in or off against [nftSet.restand]. Taken before mutex.
	laying sync.Mutex
	// held is what the set went in with, nil once it is to come off. Guarded by laying.
	held []nftRule

	mutex sync.Mutex
	rules int
}

func table() *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyINet, Name: nftTable}
}

func (s *nftSet) chain(inbound bool) *nftables.Chain {
	hook, suffix := nftables.ChainHookOutput, "out"
	if inbound {
		hook, suffix = nftables.ChainHookInput, "in"
	}
	accept := nftables.ChainPolicyAccept
	return &nftables.Chain{
		Name:     s.name + "-" + suffix,
		Table:    table(),
		Type:     nftables.ChainTypeFilter,
		Hooknum:  hook,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &accept,
	}
}

// install replaces the whole set in one batch, so there is no moment between
// the old rules and the new.
func (s *nftSet) install(rules []nftRule) error {
	s.laying.Lock()
	defer s.laying.Unlock()
	if err := s.lay(rules); err != nil {
		return err
	}
	s.held = slices.Concat([]nftRule{}, rules)
	laidSets.Store(s.name, s)
	return nil
}

func (s *nftSet) lay(rules []nftRule) error {
	connection, err := nftables.New()
	if err != nil {
		return err
	}
	builder := &nftBuilder{connection: connection, cgroup: ownCgroup(), counted: s.counted}
	connection.AddTable(table())
	count := 0
	for _, inbound := range []bool{false, true} {
		chain := connection.AddChain(s.chain(inbound))
		connection.FlushChain(chain)
		mine := directionOf(rules, inbound)
		if len(mine) == 0 {
			continue
		}
		if !s.everyPacket {
			builder.established(chain)
			count++
		}
		for _, rule := range mine {
			added, err := builder.add(chain, rule, false)
			if err != nil {
				return err
			}
			count += added
		}
	}
	if err := connection.Flush(); err != nil {
		return fmt.Errorf("nftables: %w", err)
	}
	s.mutex.Lock()
	s.rules = count
	s.mutex.Unlock()
	return nil
}

// extend adds permits ahead of the set's blocks and blocks after its permits.
func (s *nftSet) extend(rules []nftRule) error {
	s.laying.Lock()
	defer s.laying.Unlock()
	connection, err := nftables.New()
	if err != nil {
		return err
	}
	builder := &nftBuilder{connection: connection, cgroup: ownCgroup(), counted: s.counted}
	count := 0
	for _, rule := range rules {
		added, err := builder.add(s.chain(rule.inbound), rule, rule.permit)
		if err != nil {
			return err
		}
		count += added
	}
	if err := connection.Flush(); err != nil {
		return fmt.Errorf("nftables: %w", err)
	}
	s.held = append(s.held, rules...)
	s.mutex.Lock()
	s.rules += count
	s.mutex.Unlock()
	return nil
}

// remove takes the pair down, whoever installed it. An absent chain is done.
func (s *nftSet) remove() error {
	s.laying.Lock()
	defer s.laying.Unlock()
	s.held = nil
	laidSets.Delete(s.name)
	connection, err := nftables.New()
	if err != nil {
		return err
	}
	present, err := chainsOfTable(connection)
	if err != nil {
		return err
	}
	removed := false
	for _, inbound := range []bool{false, true} {
		chain := s.chain(inbound)
		if !present[chain.Name] {
			continue
		}
		connection.FlushChain(chain)
		connection.DelChain(chain)
		removed = true
	}
	if removed {
		if err := connection.Flush(); err != nil {
			return err
		}
	}
	s.mutex.Lock()
	s.rules = 0
	s.mutex.Unlock()
	return nil
}

// standing counts the rules the pair holds now, whoever put them there.
func (s *nftSet) standing() (int, error) {
	reading, err := s.read()
	return reading.rules, err
}

// nftReading is the pair as the kernel holds it: how many rules, and a digest of
// what they match and decide in their order, which the counters leave alone.
type nftReading struct {
	rules       int
	composition string
}

func (s *nftSet) read() (nftReading, error) {
	connection, err := nftables.New()
	if err != nil {
		return nftReading{}, err
	}
	present, err := chainsOfTable(connection)
	if err != nil {
		return nftReading{}, err
	}
	var reading nftReading
	digest := sha256.New()
	for _, inbound := range []bool{false, true} {
		chain := s.chain(inbound)
		if !present[chain.Name] {
			continue
		}
		rules, err := connection.GetRules(table(), chain)
		if err != nil {
			return nftReading{}, err
		}
		reading.rules += len(rules)
		fmt.Fprintf(digest, "%s %d\n", chain.Name, len(rules))
		for _, rule := range rules {
			for _, expression := range rule.Exprs {
				if _, counter := expression.(*expr.Counter); counter {
					continue
				}
				encoded, err := expr.Marshal(byte(nftables.TableFamilyINet), expression)
				if err != nil {
					return nftReading{}, fmt.Errorf("nftables: %w", err)
				}
				fmt.Fprintf(digest, "%d:", len(encoded))
				digest.Write(encoded)
			}
			digest.Write([]byte{'\n'})
		}
	}
	reading.composition = hex.EncodeToString(digest.Sum(nil))
	return reading, nil
}

// dropped sums the counters of the pair's rules as the kernel holds them now.
func (s *nftSet) dropped() (int64, error) {
	connection, err := nftables.New()
	if err != nil {
		return 0, err
	}
	present, err := chainsOfTable(connection)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, inbound := range []bool{false, true} {
		chain := s.chain(inbound)
		if !present[chain.Name] {
			continue
		}
		rules, err := connection.GetRules(table(), chain)
		if err != nil {
			return 0, err
		}
		for _, rule := range rules {
			for _, expression := range rule.Exprs {
				if counter, ok := expression.(*expr.Counter); ok {
					total += int64(counter.Packets)
				}
			}
		}
	}
	return total, nil
}

// chainsOfTable names the chains our table holds now. A failure to read is an error, not an absence.
func chainsOfTable(connection *nftables.Conn) (map[string]bool, error) {
	chains, err := connection.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return nil, fmt.Errorf("nftables: %w", err)
	}
	present := map[string]bool{}
	for _, chain := range chains {
		if chain.Table != nil && chain.Table.Name == nftTable {
			present[chain.Name] = true
		}
	}
	return present, nil
}

func (s *nftSet) installed() int {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.rules
}

// directionOf keeps one direction's rules, highest weight first and a permit
// before a block of the same weight.
func directionOf(rules []nftRule, inbound bool) []nftRule {
	mine := make([]nftRule, 0, len(rules))
	for _, rule := range rules {
		if rule.inbound == inbound {
			mine = append(mine, rule)
		}
	}
	slices.SortStableFunc(mine, func(left, right nftRule) int {
		if left.weight != right.weight {
			return int(right.weight) - int(left.weight)
		}
		switch {
		case left.permit == right.permit:
			return 0
		case left.permit:
			return -1
		default:
			return 1
		}
	})
	return mine
}

type nftBuilder struct {
	connection *nftables.Conn
	cgroup     cgroupIdentity
	counted    bool
}

// verdictOf ends a rule. A counted drop counts before it drops.
func verdictOf(permit, counted bool) []expr.Any {
	if permit {
		return []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}
	}
	if counted {
		return []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop}}
	}
	return []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}
}

func (b *nftBuilder) established(chain *nftables.Chain) {
	b.connection.AddRule(&nftables.Rule{
		Table: chain.Table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED),
				Xor:            binaryutil.NativeEndian.PutUint32(0),
			},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})
}

// add expands one planned filter into its rules: one per protocol and port, and
// one per way of naming the service. [first] puts them at the top of the chain.
func (b *nftBuilder) add(chain *nftables.Chain, rule nftRule, first bool) (int, error) {
	prefix := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfprotoOf(rule.family)}},
	}
	if rule.match.loopback {
		prefix = append(prefix, interfaceName(rule.inbound, "lo")...)
	}
	if rule.match.ifindex != 0 {
		prefix = append(prefix, interfaceIndex(rule.inbound, rule.match.ifindex)...)
	}
	if rule.match.mark != 0 {
		prefix = append(prefix, markIs(rule.match.mark)...)
	}
	type side struct {
		networks    []netip.Prefix
		destination bool
	}
	var sides []side
	for _, named := range []struct {
		prefixes []netip.Prefix
		remote   bool
	}{{rule.match.remote, true}, {rule.match.local, false}} {
		networks := ofFamily(validPrefixes(named.prefixes...), rule.family)
		if len(named.prefixes) > 0 && len(networks) == 0 {
			// Every address named is of the other family, nothing here can match.
			return 0, nil
		}
		if len(networks) > 0 {
			// The far end is the destination of an outbound flow and the source of an inbound one.
			sides = append(sides, side{networks: networks, destination: named.remote != rule.inbound})
		}
	}

	owners := [][]expr.Any{nil}
	if rule.match.own {
		owners = [][]expr.Any{markIsOurs()}
		if b.cgroup.known() {
			owners = append(owners, b.cgroup.match())
		}
	}
	protocols := []byte{0}
	if len(rule.match.protocols) > 0 {
		protocols = rule.match.protocols
	}

	count := 0
	for _, owner := range owners {
		for _, protocol := range protocols {
			for _, source := range portsOrAny(rule.match.sourcePorts) {
				for _, destination := range destinationsOf(rule.match) {
					expressions := slices.Clone(prefix)
					// An anonymous set binds to one rule, so each expanded rule gets its own.
					for _, named := range sides {
						lookup, err := b.addressSet(chain.Table, rule.family, named.networks, named.destination)
						if err != nil {
							return 0, err
						}
						expressions = append(expressions, lookup...)
					}
					expressions = append(expressions, owner...)
					if protocol != 0 {
						expressions = append(expressions,
							&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
							&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protocol}},
						)
					}
					if source != 0 {
						expressions = append(expressions, port(0, source)...)
					}
					expressions = append(expressions, destination...)
					if rule.match.icmpType >= 0 {
						expressions = append(expressions,
							&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
							&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(rule.match.icmpType)}},
						)
					}
					expressions = append(expressions, verdictOf(rule.permit, b.counted)...)
					entry := &nftables.Rule{Table: chain.Table, Chain: chain, Exprs: expressions}
					if first {
						b.connection.InsertRule(entry)
					} else {
						b.connection.AddRule(entry)
					}
					count++
				}
			}
		}
	}
	return count, nil
}

func portsOrAny(ports []uint16) []uint16 {
	if len(ports) == 0 {
		return []uint16{0}
	}
	return ports
}

// destinationsOf is one match per destination port or range, and a single empty one for any port.
func destinationsOf(match nftMatch) [][]expr.Any {
	matches := make([][]expr.Any, 0, len(match.destinationPorts)+len(match.destinationRanges))
	for _, number := range match.destinationPorts {
		matches = append(matches, port(2, number))
	}
	for _, span := range match.destinationRanges {
		if span.From == span.To {
			matches = append(matches, port(2, span.From))
		} else {
			matches = append(matches, portRange(2, span))
		}
	}
	if len(matches) == 0 {
		return [][]expr.Any{nil}
	}
	return matches
}

func portRange(offset uint32, span flowcond.Range) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: 2},
		&expr.Range{
			Op:       expr.CmpOpEq,
			Register: 1,
			FromData: binaryutil.BigEndian.PutUint16(span.From),
			ToData:   binaryutil.BigEndian.PutUint16(span.To),
		},
	}
}

func port(offset uint32, number uint16) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(number)},
	}
}

func nfprotoOf(family dnsFamily) byte {
	if family == familyV6 {
		return unix.NFPROTO_IPV6
	}
	return unix.NFPROTO_IPV4
}

func interfaceName(inbound bool, name string) []expr.Any {
	key := expr.MetaKeyOIFNAME
	if inbound {
		key = expr.MetaKeyIIFNAME
	}
	padded := make([]byte, unix.IFNAMSIZ)
	copy(padded, name)
	return []expr.Any{
		&expr.Meta{Key: key, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: padded},
	}
}

func interfaceIndex(inbound bool, index uint32) []expr.Any {
	key := expr.MetaKeyOIF
	if inbound {
		key = expr.MetaKeyIIF
	}
	return []expr.Any{
		&expr.Meta{Key: key, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(index)},
	}
}

func markIsOurs() []expr.Any { return markIs(route.Mark) }

func markIs(mark uint32) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(mark)},
	}
}

// markPermits pass what leaves with [mark], in both families, on [ifindex] or
// anywhere: on Windows the split tunnel driver's own permits do this.
func markPermits(mark uint32, ifindex uint32, weight uint8) []nftRule {
	rules := make([]nftRule, 0, 2)
	for _, family := range []dnsFamily{familyV4, familyV6} {
		rules = append(rules, nftRule{
			family: family,
			weight: weight,
			permit: true,
			match:  nftMatch{icmpType: -1, mark: mark, ifindex: ifindex},
		})
	}
	return rules
}

// addressSet puts [networks] into an anonymous interval set and answers the
// expressions that look the flow's address up in it.
func (b *nftBuilder) addressSet(
	owner *nftables.Table, family dnsFamily, networks []netip.Prefix, destination bool,
) ([]expr.Any, error) {
	keyType, offset, length := nftables.TypeIPAddr, uint32(16), uint32(4)
	if !destination {
		offset = 12
	}
	if family == familyV6 {
		keyType, offset, length = nftables.TypeIP6Addr, 24, 16
		if !destination {
			offset = 8
		}
	}
	set := &nftables.Set{
		Table:     owner,
		Anonymous: true,
		Constant:  true,
		Interval:  true,
		KeyType:   keyType,
	}
	if err := b.connection.AddSet(set, intervalsOf(networks)); err != nil {
		return nil, err
	}
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
	}, nil
}

// intervalsOf merges overlapping prefixes, which the kernel refuses in one set,
// into start and past-the-end elements.
func intervalsOf(networks []netip.Prefix) []nftables.SetElement {
	var builder netipx.IPSetBuilder
	for _, network := range networks {
		builder.AddPrefix(network.Masked())
	}
	merged, err := builder.IPSet()
	if err != nil {
		return nil
	}
	ranges := merged.Ranges()
	elements := make([]nftables.SetElement, 0, 2*len(ranges))
	for _, span := range ranges {
		elements = append(elements, nftables.SetElement{Key: span.From().AsSlice()})
		if next := span.To().Next(); next.IsValid() && next.BitLen() == span.To().BitLen() {
			elements = append(elements, nftables.SetElement{Key: next.AsSlice(), IntervalEnd: true})
		}
	}
	return elements
}

// cgroupIdentity is the service's own control group, the closest Linux has to a
// WFP application ID: every socket of the service, marked or not.
type cgroupIdentity struct {
	id    uint64
	level uint32
}

func (c cgroupIdentity) known() bool { return c.level > 0 }

func (c cgroupIdentity) match() []expr.Any {
	return []expr.Any{
		&expr.Socket{Key: expr.SocketKeyCgroupv2, Level: c.level, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint64(c.id)},
	}
}

var ownCgroup = sync.OnceValue(func() cgroupIdentity {
	identity, err := readOwnCgroup("/proc/self/cgroup", "/sys/fs/cgroup")
	if err != nil {
		return cgroupIdentity{}
	}
	return identity
})

// readOwnCgroup reads the unified hierarchy's path of this process. The root
// group is everything on the machine, so it names nothing.
func readOwnCgroup(membership, mount string) (cgroupIdentity, error) {
	file, err := os.Open(membership)
	if err != nil {
		return cgroupIdentity{}, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		path, unified := strings.CutPrefix(scanner.Text(), "0::")
		if !unified {
			continue
		}
		parts := strings.Split(strings.Trim(path, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			return cgroupIdentity{}, errors.New("the service runs in the root group")
		}
		var status syscall.Stat_t
		if err := syscall.Stat(filepath.Join(mount, path), &status); err != nil {
			return cgroupIdentity{}, err
		}
		return cgroupIdentity{id: status.Ino, level: uint32(len(parts))}, nil
	}
	return cgroupIdentity{}, errors.New("no unified hierarchy")
}
