package route

// Ledger keeps nothing on Linux: the routes it would record carry [Protocol],
// by which [Leftover] finds them.
type Ledger struct{}

func (*Ledger) RecordIn(string) {}

func (*Ledger) ClearLeftover() {}

func (*Ledger) Pending() int { return 0 }
