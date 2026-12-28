package tunnel

import "testing"

// entryMove is a session under the [running] first hop given [next] and [mtu].
type entryMove struct {
	name         string
	running      *Entry
	next         *Entry
	mtu          string
	takes, moves bool
}

func readEntry(t *testing.T, block string) *Entry {
	t.Helper()
	entry, err := EntryFrom(withEntry(block))
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

func entryMoves(t *testing.T) []entryMove {
	t.Helper()
	sized := func() *Entry { return readEntry(t, awgClientJSON()) }
	unsized := func() *Entry {
		entry := sized()
		entry.wireGuard.Interface.MTU = 0
		return entry
	}
	another := readEntry(t, awgClientJSON(`"hostName": "203.0.113.10"`, `"hostName": "203.0.113.30"`))
	return []entryMove{
		{"the same entry", sized(), sized(), "1420", true, false},
		{"another server", sized(), another, "1420", true, true},
		{"the same sized entry under another session size", sized(), sized(), "1280", true, false},
		{"the same unsized entry under another session size", unsized(), unsized(), "1280", true, true},
		{"the same unsized entry under the same session size", unsized(), unsized(), "1420", true, false},
		{"straight", sized(), nil, "1420", true, true},
		{"a chain coming", nil, sized(), "1420", true, true},
		{"straight still", nil, nil, "1420", true, false},
	}
}

func checkEntryMoves(t *testing.T, moves []entryMove, under func(t *testing.T, running *Entry) carrier) {
	t.Helper()
	for _, test := range moves {
		t.Run(test.name, func(t *testing.T) {
			next := wgQuick(t, "10.9.0.5/32", plain, test.mtu, everywhere)
			takes, moves := under(t, test.running).takes(next, test.next)
			if takes != test.takes || moves != test.moves {
				t.Errorf("takes %v, moves %v; want %v, %v", takes, moves, test.takes, test.moves)
			}
		})
	}
}
