package route

import (
	"fmt"
	"os"
	"slices"
	"sync"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"

	"verqis-service/internal/logging"
)

// A connection made from outside the tunnel, SSH to a public address or a port Docker publishes,
// would answer into it. It is marked only when its source is not reached back through the
// interface it came in on, so a container's own connections still go into the tunnel.
const repliesTable = "verqis-route"

// srcValidMark lets a strict rp_filter see the mark, as wg-quick has it.
const srcValidMark = "/proc/sys/net/ipv4/conf/all/src_valid_mark"

func repliesOf() *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyINet, Name: repliesTable}
}

var (
	repliesMutex sync.Mutex
	// repliesKept is whether the marking is to stand.
	repliesKept bool
)

// keepReplies lays the marking. A session goes on without it, only the connections made from outside are lost.
func keepReplies() error {
	repliesMutex.Lock()
	defer repliesMutex.Unlock()
	repliesKept = true
	return layReplies()
}

// RestandReplies lays the marking again when something outside took its table.
func RestandReplies() {
	repliesMutex.Lock()
	defer repliesMutex.Unlock()
	if !repliesKept {
		return
	}
	connection, err := nftables.New()
	if err != nil {
		return
	}
	if standing, err := repliesStand(connection); err != nil || standing {
		return
	}
	if err := layReplies(); err != nil {
		logging.Printf("connections from outside the tunnel will answer into it: %v", err)
		return
	}
	logging.Printf("the marking of connections from outside the tunnel was gone, laid again")
}

func layReplies() error {
	if err := os.WriteFile(srcValidMark, []byte("1"), 0o644); err != nil {
		return err
	}
	connection, err := nftables.New()
	if err != nil {
		return err
	}
	table := connection.AddTable(repliesOf())
	accept := nftables.ChainPolicyAccept
	incoming := connection.AddChain(&nftables.Chain{
		Name:     "incoming",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityMangle,
		Policy:   &accept,
	})
	outgoing := connection.AddChain(&nftables.Chain{
		Name:     "outgoing",
		Table:    table,
		Type:     nftables.ChainTypeRoute,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityMangle,
		Policy:   &accept,
	})
	connection.FlushChain(incoming)
	connection.FlushChain(outgoing)

	connection.AddRule(&nftables.Rule{Table: table, Chain: incoming, Exprs: slices.Concat(
		[]expr.Any{
			&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW),
				Xor:            binaryutil.NativeEndian.PutUint32(0),
			},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
			&expr.Ct{Register: 1, Key: expr.CtKeyMARK},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
			&expr.Fib{Register: 1, FlagSADDR: true, FlagIIF: true, ResultOIF: true},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
		},
		setMark(&expr.Ct{Key: expr.CtKeyMARK, Register: 1, SourceRegister: true}),
	)})
	for _, chain := range []*nftables.Chain{incoming, outgoing} {
		connection.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: slices.Concat(
			[]expr.Any{
				// Another owner's mark is left as it is.
				&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
				&expr.Ct{Register: 1, Key: expr.CtKeyMARK},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(replyMark)},
			},
			setMark(&expr.Meta{Key: expr.MetaKeyMARK, Register: 1, SourceRegister: true}),
		)})
	}
	if err := connection.Flush(); err != nil {
		return fmt.Errorf("nftables: %w", err)
	}
	return nil
}

func setMark(target expr.Any) []expr.Any {
	return []expr.Any{
		&expr.Immediate{Register: 1, Data: binaryutil.NativeEndian.PutUint32(replyMark)},
		target,
	}
}

// removeReplies takes the table away when it is there. src_valid_mark stays, as wg-quick leaves it.
func removeReplies() {
	repliesMutex.Lock()
	defer repliesMutex.Unlock()
	repliesKept = false
	connection, err := nftables.New()
	if err != nil {
		return
	}
	if standing, err := repliesStand(connection); err != nil || !standing {
		return
	}
	connection.DelTable(repliesOf())
	_ = connection.Flush()
}

func repliesStand(connection *nftables.Conn) (bool, error) {
	tables, err := connection.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(tables, func(table *nftables.Table) bool { return table.Name == repliesTable }), nil
}
