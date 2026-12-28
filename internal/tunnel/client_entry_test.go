package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"

	"verqis-service/internal/route"
)

const doorJSON = `{"port": 24680, "user": "verqis", "password": "s3cret"}`

func withEntry(entry string) []byte {
	return []byte(strings.Replace(awgClientJSON(), `"protocol": "awg",`, `"protocol": "awg", "clientEntry": `+entry+`,`, 1))
}

// clientOn is the session of the test config on another [address].
func clientOn(address string) string {
	return strings.ReplaceAll(awgClientJSON(), "203.0.113.10", address)
}

// behind is [block] reached through the server of [before].
func behind(block, before string) string {
	return strings.Replace(block, `{`, `{"clientEntry": `+before+`, `, 1)
}

func TestAChainIsReadServerByServer(t *testing.T) {
	first, second := clientOn("203.0.113.30"), clientOn("203.0.113.20")
	entry, err := EntryFrom(withEntry(behind(awgClientJSON(), behind(second, first))))
	if err != nil {
		t.Fatalf("the chain was refused: %v", err)
	}
	if entry.before == nil || entry.before.before == nil || entry.before.before.before != nil {
		t.Fatal("the chain lost a server")
	}
	if server := entry.server(); server != netip.MustParseAddr("203.0.113.30") {
		t.Errorf("the chain leaves the machine for %v, want its first server", server)
	}

	if _, err := EntryFrom(withEntry(behind(awgClientJSON(), behind(second, behind(second, first))))); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("a chain of five servers: got %v", err)
	}
}

func TestACoreOfAChainIsReachedOnlyThroughADoor(t *testing.T) {
	core := `{"protocol": "xray", "hostName": "203.0.113.20", "xray_config_data": {"config": "{}"}, "door": ` + doorJSON + `}`
	if _, err := EntryFrom(withEntry(behind(core, awgClientJSON()))); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("a server with no door before a core: got %v", err)
	}
	guarded := strings.Replace(awgClientJSON(), `"protocol": "awg",`, `"protocol": "awg", "door": `+doorJSON+`,`, 1)
	if _, err := EntryFrom(withEntry(behind(core, guarded))); err != nil {
		t.Errorf("a server behind its door before a core: got %v", err)
	}
	if _, err := xrayHopFrom(context.Background(), withEntry(behind(guarded, core))); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("an XRay session through a second core: got %v", err)
	}
}

// keeping is [block] with 198.51.100.0/24 leaving from its server.
func keeping(block string) string {
	const packed = "H4sIAAAAAAAAAzO0tNAzNdQzNDDQM9A3MuECAPS40eAQAAAA"
	return strings.Replace(block, `{`, `{"stayRanges": "`+packed+`", `, 1)
}

func TestWhatLeavesFromAServerOfTheChainIsReadWithIt(t *testing.T) {
	entry := readEntry(t, keeping(awgClientJSON()))
	if !entry.stay.Holds(netip.MustParseAddr("198.51.100.80")) || entry.stay.Holds(netip.MustParseAddr("8.8.8.8")) {
		t.Error("the list was read as another one")
	}
	if sameEntry(entry, readEntry(t, awgClientJSON())) {
		t.Error("a chain keeping nothing was taken for the one that keeps")
	}
	if _, err := EntryFrom(withEntry(strings.Replace(awgClientJSON(), `{`, `{"stayRanges": "garbage", `, 1))); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("a list that cannot be read: got %v", err)
	}
}

func TestEveryServerOfAChainRisesAndCloses(t *testing.T) {
	entry := readEntry(t, behind(awgClientJSON(), clientOn("127.0.0.1")))
	raised, err := entry.raise("", defaultBind(), device.NewLogger(device.LogLevelSilent, ""), hopSizes{1300, 1360})
	if err != nil {
		t.Fatalf("the chain did not rise: %v", err)
	}
	if len(raised.servers) != 2 {
		t.Errorf("%d servers rose", len(raised.servers))
	}
	if err := raised.port(); err != nil {
		t.Errorf("the first server took no new port: %v", err)
	}
	if _, _, err := raised.bind.Open(0); err != nil {
		t.Errorf("the last server carries no sockets: %v", err)
	}
	raised.close()
}

func TestAnXRayEntryIsKeptWithItsDoor(t *testing.T) {
	entry, err := EntryFrom(withEntry(`{"protocol": "xray", "hostName": "203.0.113.20",
		"xray_config_data": {"config": "{}"}, "door": ` + doorJSON + `}`))
	if err != nil {
		t.Fatalf("the entry was refused: %v", err)
	}
	if entry.xray == nil || entry.wireGuard != nil {
		t.Fatalf("the entry was read as WireGuard")
	}
	if *entry.door != (Door{Port: 24680, User: "verqis", Password: "s3cret"}) {
		t.Errorf("door = %+v", *entry.door)
	}
}

func TestAnEntryWhoseDoorCannotBeEnteredRefusesTheSession(t *testing.T) {
	for _, entry := range []string{
		`{"protocol": "xray", "hostName": "203.0.113.20", "xray_config_data": {"config": "{}"}}`,
		`{"protocol": "xray", "door": {"port": 0, "user": "verqis", "password": "s3cret"}}`,
		`{"protocol": "xray", "door": {"port": 70000, "user": "verqis", "password": "s3cret"}}`,
		`{"protocol": "xray", "door": {"port": 24680, "user": "verqis"}}`,
	} {
		if _, err := EntryFrom(withEntry(entry)); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: got %v", entry, err)
		}
	}
}

func TestAnXRaySessionTakesAWireGuardEntryOnlyBehindADoor(t *testing.T) {
	if _, err := xrayHopFrom(context.Background(), withEntry(awgClientJSON())); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("an entry with no door: got %v", err)
	}
	if _, err := xrayHopFrom(context.Background(), withEntry(`{"protocol": "xray", "door": `+doorJSON+`}`)); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("an XRay entry: got %v", err)
	}
}

func TestTheDoorOfAWireGuardHopAnswersUntilTheHopCloses(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	door := fmt.Sprintf(`{"port": %d, "user": "verqis", "password": "s3cret"}`, port)
	entry := strings.Replace(awgClientJSON(), `"protocol": "awg",`, `"protocol": "awg", "door": `+door+`,`, 1)

	raise, err := xrayHopFrom(context.Background(), withEntry(entry))
	if err != nil {
		t.Fatalf("the hop was refused: %v", err)
	}
	hop, err := raise(route.Physical{})
	if err != nil {
		t.Fatalf("the hop did not rise: %v", err)
	}
	address := fmt.Sprintf("127.0.0.1:%d", port)
	connection, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatalf("the door did not answer: %v", err)
	}
	_ = connection.Close()

	hop.Close()
	if connection, err := net.Dial("tcp", address); err == nil {
		_ = connection.Close()
		t.Error("the door answered after the hop closed")
	}
}

func TestAChainKeepsItsHopOnlyThroughTheSameEntry(t *testing.T) {
	read := func(block string) *Entry {
		entry, err := EntryFrom(withEntry(block))
		if err != nil {
			t.Fatalf("the entry was refused: %v", err)
		}
		return entry
	}
	xrayEntry := `{"protocol": "xray", "hostName": "203.0.113.20", "xray_config_data": {"config": "{}"}, "door": ` + doorJSON + `}`
	running := read(awgClientJSON())

	for _, test := range []struct {
		name string
		next *Entry
		same bool
	}{
		{"the same entry", read(awgClientJSON()), true},
		{"another server", read(awgClientJSON(`"hostName": "203.0.113.10"`, `"hostName": "203.0.113.30"`)), false},
		{"another family", read(xrayEntry), false},
		{"straight", nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if same := sameEntry(running, test.next); same != test.same {
				t.Errorf("the hop stays: %v, want %v", same, test.same)
			}
		})
	}
	if !sameEntry(nil, nil) {
		t.Error("a session going straight was told it had lost its hop")
	}
}

func TestAWireGuardAddressKeepsItsOrderAndOneFormOfIPv4(t *testing.T) {
	config := wgQuick(t, "10.8.1.2/32, fd00::2/128", plain, "1280", everywhere)
	mapped := config.Interface.Addresses[0]
	mapped.IP = net.ParseIP("10.8.1.3").To16()
	broken := config.Interface.Addresses[0]
	broken.IP = net.IP{10, 8, 1}
	config.Interface.Addresses = append(config.Interface.Addresses, broken, mapped)
	config.Interface.DNS = append(config.Interface.DNS, net.IP{1, 1}, net.ParseIP("fd00::53"))

	addresses := interfaceAddressesOf(config)
	resolvers := resolversOf(config)

	if want := []netip.Addr{
		netip.MustParseAddr("10.8.1.2"), netip.MustParseAddr("fd00::2"), netip.MustParseAddr("10.8.1.3"),
	}; !slices.Equal(addresses, want) {
		t.Errorf("addresses = %v, want %v", addresses, want)
	}
	if want := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("fd00::53")}; !slices.Equal(resolvers, want) {
		t.Errorf("resolvers = %v, want %v", resolvers, want)
	}
}
