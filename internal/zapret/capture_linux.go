package zapret

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"verqis-service/internal/logging"
)

// captureTable hands nfqws2 the first packets of what a run asks for. Without it every packet is left alone.
const captureTable = "verqis-dpi"

// capturedPackets is how far into a connection packets are queued, zapret2's
// own default: past the handshake nothing is rewritten.
const capturedPackets = 12

func captureOf() *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyINet, Name: captureTable}
}

var (
	captureMutex sync.Mutex
	// heldCapture is what the run going on captures, nil without one.
	heldCapture *Capture
)

// layCapture replaces whatever table an earlier run left with this one's.
func layCapture(capture Capture) error {
	captureMutex.Lock()
	defer captureMutex.Unlock()
	if err := layTaking(capture, queue); err != nil {
		return err
	}
	heldCapture = &capture
	return nil
}

// RestandCapture lays the table of the run going on again when something outside took it.
func RestandCapture() {
	captureMutex.Lock()
	defer captureMutex.Unlock()
	if heldCapture == nil {
		return
	}
	connection, err := nftables.New()
	if err != nil {
		return
	}
	if standing, err := captureStands(connection); err != nil || standing {
		return
	}
	if err := layTaking(*heldCapture, queue); err != nil {
		logging.Printf("dpi engine: the capture is gone and was not laid again: %v", err)
		return
	}
	logging.Printf("dpi engine: the capture was gone, laid again")
}

// layTaking lays the table with [take] done to what it captures.
func layTaking(capture Capture, take func() []expr.Any) error {
	if len(capture.Interfaces) == 0 {
		return ErrNoInterface
	}
	rules, err := captureRules(capture, take)
	if err != nil {
		return err
	}
	answers, err := answerRules(capture, take)
	if err != nil {
		return err
	}
	connection, err := nftables.New()
	if err != nil {
		return err
	}
	if standing, err := captureStands(connection); err == nil && standing {
		connection.DelTable(captureOf())
	}
	table := connection.AddTable(captureOf())
	accept := nftables.ChainPolicyAccept
	outgoing := connection.AddChain(&nftables.Chain{
		Name:     "outgoing",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityNATSource + 1),
		Policy:   &accept,
	})
	queued := connection.AddChain(&nftables.Chain{Name: "queued", Table: table})
	// Before a NAT turns the answer back, so it carries the addresses outgoing saw.
	incoming := connection.AddChain(&nftables.Chain{
		Name:     "incoming",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityNATDest - 1),
		Policy:   &accept,
	})
	answered := connection.AddChain(&nftables.Chain{Name: "answered", Table: table})
	// What nfqws2 sends itself must not meet conntrack: a NAT on the way would rewrite it.
	untracked := connection.AddChain(&nftables.Chain{
		Name:     "untracked",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityConntrackDefrag - 1),
		Policy:   &accept,
	})

	connection.AddRule(&nftables.Rule{Table: table, Chain: untracked, Exprs: append(desyncMarked(), &expr.Notrack{})})
	connection.AddRule(&nftables.Rule{Table: table, Chain: outgoing, Exprs: append(desyncMarked(), accepting())})
	for _, index := range capture.Interfaces {
		connection.AddRule(&nftables.Rule{Table: table, Chain: outgoing, Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyOIF, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(index)},
			&expr.Verdict{Kind: expr.VerdictJump, Chain: queued.Name},
		}})
	}
	for _, index := range capture.Interfaces {
		connection.AddRule(&nftables.Rule{Table: table, Chain: incoming, Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIF, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(index)},
			&expr.Verdict{Kind: expr.VerdictJump, Chain: answered.Name},
		}})
	}
	for _, rule := range rules {
		connection.AddRule(&nftables.Rule{Table: table, Chain: queued, Exprs: rule})
	}
	for _, rule := range answers {
		connection.AddRule(&nftables.Rule{Table: table, Chain: answered, Exprs: rule})
	}
	if err := connection.Flush(); err != nil {
		return fmt.Errorf("nftables: %w", err)
	}
	return nil
}

// SweepCapture takes away a table a service that died left standing.
func SweepCapture() error {
	captureMutex.Lock()
	defer captureMutex.Unlock()
	heldCapture = nil
	connection, err := nftables.New()
	if err != nil {
		return err
	}
	standing, err := captureStands(connection)
	if err != nil || !standing {
		return err
	}
	connection.DelTable(captureOf())
	return connection.Flush()
}

func captureStands(connection *nftables.Conn) (bool, error) {
	tables, err := connection.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(tables, func(table *nftables.Table) bool { return table.Name == captureTable }), nil
}

// captureRules are the queued chain in order: the session's server and anyone
// a probe does not aim at go untouched, then a connection's first packets to
// the ports and of the contents asked for go to the queue.
func captureRules(capture Capture, take func() []expr.Any) ([][]expr.Any, error) {
	rules := append(peerRules(capture, destination), pastTheFirstPackets())

	for _, protocol := range []struct {
		number byte
		ports  []string
	}{{unix.IPPROTO_TCP, capture.TCPPorts}, {unix.IPPROTO_UDP, capture.UDPPorts}} {
		for _, entry := range protocol.ports {
			low, high, err := portRange(entry)
			if err != nil {
				return nil, err
			}
			rules = append(rules, slices.Concat(
				protocolIs(protocol.number),
				portIn(destination, low, high),
				take(),
			))
		}
	}
	for _, content := range capture.Content {
		matches, known := contentMatches[content]
		if !known {
			return nil, fmt.Errorf("%w: no capture for %q", ErrInvalidPlan, content)
		}
		for _, match := range matches {
			rules = append(rules, slices.Concat(protocolIs(unix.IPPROTO_UDP), match, take()))
		}
	}
	return rules, nil
}

// answerRules are the answered chain: the SYN-ACK from the ports asked for,
// where nfqws2 reads the TTL the server's packets arrive with. Nothing past it
// is needed, and the rest of a download would go through user space.
func answerRules(capture Capture, take func() []expr.Any) ([][]expr.Any, error) {
	rules := peerRules(capture, source)
	for _, entry := range capture.TCPPorts {
		low, high, err := portRange(entry)
		if err != nil {
			return nil, err
		}
		rules = append(rules, slices.Concat(protocolIs(unix.IPPROTO_TCP), portIn(source, low, high), synAck(), take()))
	}
	return rules, nil
}

// side is the end of a packet a rule reads: the far one is the destination of
// what leaves and the source of what arrives.
type side bool

const (
	destination side = false
	source      side = true
)

// peerRules return from the chain what is to or from the session's server, or
// what a probe does not aim at, with the far end read at [far].
func peerRules(capture Capture, far side) [][]expr.Any {
	var rules [][]expr.Any
	for _, address := range capture.Exclude {
		if address = address.Unmap(); address.IsValid() {
			rules = append(rules, append(peer(address, expr.CmpOpEq, far), returning()))
		}
	}
	if len(capture.Only) > 0 {
		for _, family := range []byte{unix.NFPROTO_IPV4, unix.NFPROTO_IPV6} {
			rule := familyIs(family)
			for _, address := range capture.Only {
				if address = address.Unmap(); address.IsValid() && familyOf(address) == family {
					rule = append(rule, peer(address, expr.CmpOpNeq, far)[2:]...)
				}
			}
			rules = append(rules, append(rule, returning()))
		}
	}
	return rules
}

func portIn(far side, low, high uint16) []expr.Any {
	offset := uint32(2)
	if far == source {
		offset = 0
	}
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: 2},
		&expr.Range{Op: expr.CmpOpEq, Register: 1,
			FromData: binaryutil.BigEndian.PutUint16(low), ToData: binaryutil.BigEndian.PutUint16(high)},
	}
}

func synAck() []expr.Any {
	const synAndAck = 0x02 | 0x10
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{synAndAck}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{synAndAck}},
	}
}

// contentMatches are the WinDivert filters of arguments.go in nftables terms,
// counted from the UDP header: the payload starts at its eighth byte.
var contentMatches = map[string][][]expr.Any{
	"stun": {slices.Concat(
		udpLengthAtLeast(8+20),
		payloadIs(8+4, []byte{0x21, 0x12, 0xA4, 0x42}),
		payloadMasked(8, 0xC0, 0),
	)},
	"discord": {
		discordFrom(50000, 50099),
		discordFrom(19294, 19344),
	},
	"quic": {
		slices.Concat(udpLengthAtLeast(8+256), payloadMasked(8, 0xF0, 0xC0), payloadIs(8+1, []byte{0, 0, 0, 1})),
		slices.Concat(udpLengthAtLeast(8+256), payloadMasked(8, 0xF0, 0xD0), payloadIs(8+1, []byte{0x6B, 0x33, 0x43, 0xCF})),
	},
}

func discordFrom(low, high uint16) []expr.Any {
	match := []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Range{Op: expr.CmpOpEq, Register: 1,
			FromData: binaryutil.BigEndian.PutUint16(low), ToData: binaryutil.BigEndian.PutUint16(high)},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 4, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(8 + 74)},
	}
	match = append(match, payloadIs(8, []byte{0x00, 0x01, 0x00, 0x46})...)
	// Payload32[2] through Payload32[17]: sixty-four zero bytes, a register at a time.
	for offset := uint32(8 + 8); offset < 8+72; offset += 16 {
		match = append(match, payloadIs(offset, make([]byte, 16))...)
	}
	return match
}

func udpLengthAtLeast(length uint16) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 4, Len: 2},
		&expr.Cmp{Op: expr.CmpOpGte, Register: 1, Data: binaryutil.BigEndian.PutUint16(length)},
	}
}

func payloadIs(offset uint32, want []byte) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: uint32(len(want))},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: want},
	}
}

func payloadMasked(offset uint32, mask, want byte) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{mask}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{want}},
	}
}

// pastTheFirstPackets returns a connection whose original direction has sent
// more than [capturedPackets]. The counter is in host order, and cmp compares
// bytes, so it is turned around first, as nft does.
func pastTheFirstPackets() []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: 1, Key: expr.CtKeyPKTS, Direction: 0},
		&expr.Byteorder{SourceRegister: 1, DestRegister: 1, Op: expr.ByteorderHton, Len: 8, Size: 8},
		&expr.Cmp{Op: expr.CmpOpGt, Register: 1, Data: binary.BigEndian.AppendUint64(nil, capturedPackets)},
		returning(),
	}
}

func desyncMarked() []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(DesyncMark), Xor: binaryutil.NativeEndian.PutUint32(0)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
	}
}

func familyOf(address netip.Addr) byte {
	if address.Is4() {
		return unix.NFPROTO_IPV4
	}
	return unix.NFPROTO_IPV6
}

func familyIs(family byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
	}
}

func protocolIs(number byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{number}},
	}
}

// peer compares the address at [far] with [address].
func peer(address netip.Addr, op expr.CmpOp, far side) []expr.Any {
	offset, length := uint32(16), uint32(4)
	if address.Is6() {
		offset, length = 24, 16
	}
	if far == source {
		offset -= length
	}
	return append(familyIs(familyOf(address)),
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
		&expr.Cmp{Op: op, Register: 1, Data: address.AsSlice()},
	)
}

// portRange reads "443" or "9000-9010", which the plan has already checked.
func portRange(entry string) (uint16, uint16, error) {
	lowText, highText, isRange := strings.Cut(entry, "-")
	low, err := strconv.ParseUint(lowText, 10, 16)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: port %q", ErrInvalidPlan, entry)
	}
	if !isRange {
		return uint16(low), uint16(low), nil
	}
	high, err := strconv.ParseUint(highText, 10, 16)
	if err != nil || high < low {
		return 0, 0, fmt.Errorf("%w: port %q", ErrInvalidPlan, entry)
	}
	return uint16(low), uint16(high), nil
}

func queue() []expr.Any {
	return []expr.Any{&expr.Queue{Num: Queue, Flag: expr.QueueFlagBypass}}
}

func returning() expr.Any { return &expr.Verdict{Kind: expr.VerdictReturn} }

func accepting() expr.Any { return &expr.Verdict{Kind: expr.VerdictAccept} }
