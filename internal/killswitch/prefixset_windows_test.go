package killswitch

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"verqis-service/internal/wfp"
)

// What a session that only grows costs the filtering engine: the tunnel gate's
// permits added one answered address at a time, as many as VERQIS_WFP_GROWTH
// names, then released. Permits only, in a dynamic session of their own.
func TestTheGateCostAsItGrows(t *testing.T) {
	count, _ := strconv.Atoi(os.Getenv("VERQIS_WFP_GROWTH"))
	if count == 0 {
		t.Skip("VERQIS_WFP_GROWTH names no size")
	}
	key, err := newSublayerKey()
	if err != nil {
		t.Fatal(err)
	}
	engine, err := wfp.Open("Verqis gate growth", "Measures the gate, taken down as the test ends", true)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip(elevationSkip)
	}
	if err != nil {
		t.Fatalf("no WFP engine: %v", err)
	}
	if err = engine.InTransaction(func() error {
		return engine.AddSublayer(wfp.Sublayer{Key: key, Name: "Verqis-Gate-Growth", Description: "Goes with the test"})
	}); errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		engine.Close()
		t.Skip(elevationSkip)
	} else if err != nil {
		engine.Close()
		t.Fatalf("no sublayer: %v", err)
	}
	var set prefixSet[netip.Prefix]
	set.replace(engine, key, nil)
	connectsEmpty := connecting(t, 500)

	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	adds := make([]time.Duration, 0, count)
	for index := range count {
		destination := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64 + byte(index>>16), byte(index >> 8), byte(index)}), 32)
		started := time.Now()
		if _, err := set.add(destination, gatePermitsOfBoth); err != nil {
			t.Fatalf("the permit for address %d was refused: %v", index, err)
		}
		adds = append(adds, time.Since(started))
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	filters, err := engine.CountFiltersIn(key, wfp.Live, killSwitchLayers...)
	if err != nil {
		t.Fatalf("the filters could not be counted: %v", err)
	}
	connectsFull := connecting(t, 500)
	t.Logf("500 loopback connections took %v with the set empty, %v with it full", connectsEmpty, connectsFull)
	released := time.Now()
	held, _ := set.release()
	t.Logf("%d addresses, %d filters; the first thousand added in %v, p95 %v, the last in %v, p95 %v; heap +%d KiB; released in %v",
		held, filters,
		total(adds[:min(1000, count)]), percentile(adds[:min(1000, count)], 95),
		total(adds[max(0, count-1000):]), percentile(adds[max(0, count-1000):], 95),
		(int64(after.HeapAlloc)-int64(before.HeapAlloc))>>10, time.Since(released))
}

// connecting is how long [times] TCP connections on the loopback take, each
// classified at the connect and accept layers the set stands in.
func connecting(t *testing.T, times int) time.Duration {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_ = connection.Close()
		}
	}()
	started := time.Now()
	for range times {
		connection, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatalf("a loopback connection failed: %v", err)
		}
		_ = connection.Close()
	}
	return time.Since(started)
}

func total(samples []time.Duration) time.Duration {
	var sum time.Duration
	for _, sample := range samples {
		sum += sample
	}
	return sum
}

func percentile(samples []time.Duration, rank int) time.Duration {
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	return sorted[(len(sorted)-1)*rank/100]
}

// The same addresses as [TestTheGateCostAsItGrows], VERQIS_WFP_GROUP to a
// filter, which is what grouping them would cost a connection.
func TestTheGateCostWhenGrouped(t *testing.T) {
	count, _ := strconv.Atoi(os.Getenv("VERQIS_WFP_GROWTH"))
	group, _ := strconv.Atoi(os.Getenv("VERQIS_WFP_GROUP"))
	if count == 0 || group == 0 {
		t.Skip("VERQIS_WFP_GROWTH and VERQIS_WFP_GROUP name no size")
	}
	key, err := newSublayerKey()
	if err != nil {
		t.Fatal(err)
	}
	engine, err := wfp.Open("Verqis gate growth", "Measures the gate, taken down as the test ends", true)
	if err != nil {
		t.Skipf("no WFP engine: %v", err)
	}
	defer engine.Close()
	if err = engine.InTransaction(func() error {
		return engine.AddSublayer(wfp.Sublayer{Key: key, Name: "Verqis-Gate-Growth", Description: "Goes with the test"})
	}); err != nil {
		t.Skipf("no sublayer: %v", err)
	}
	empty := connecting(t, 500)
	var destinations []netip.Prefix
	for index := range count {
		destinations = append(destinations, netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64 + byte(index>>16), byte(index >> 8), byte(index)}), 32))
	}
	started := time.Now()
	for chunk := range slices.Chunk(destinations, group) {
		if err := engine.InTransaction(func() error {
			return addAll(engine, gatePermits(chunk, familyV4), nil, lifetime{sublayer: key})
		}); err != nil {
			t.Fatalf("a group of %d was refused: %v", len(chunk), err)
		}
	}
	added := time.Since(started)
	filters, _ := engine.CountFiltersIn(key, wfp.Live, killSwitchLayers...)
	full := connecting(t, 500)
	t.Logf("%d addresses in %d filters added in %v; 500 loopback connections took %v empty, %v full", count, filters, added, empty, full)
}

// Destinations added one by one are merged into groups, both families kept, and
// the merged ones' own filters go.
func TestASetMergesWhatItWasGivenOneByOne(t *testing.T) {
	key, err := newSublayerKey()
	if err != nil {
		t.Fatal(err)
	}
	engine, err := wfp.Open("Verqis set merge", "Checks the merge, taken down as the test ends", true)
	if err != nil {
		t.Skipf("no WFP engine: %v", err)
	}
	if err = engine.InTransaction(func() error {
		return engine.AddSublayer(wfp.Sublayer{Key: key, Name: "Verqis-Set-Merge", Description: "Goes with the test"})
	}); errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		engine.Close()
		t.Skip(elevationSkip)
	} else if err != nil {
		engine.Close()
		t.Fatalf("no sublayer: %v", err)
	}
	var set prefixSet[netip.Prefix]
	set.replace(engine, key, nil)
	defer set.release()

	const added = 2*groupedDestinations + 88
	for index := range added {
		destination := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, byte(index >> 8), byte(index)}), 32)
		if index < 10 {
			destination = netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(index)}), 128)
		}
		if _, err := set.add(destination, gatePermitsOfBoth); err != nil {
			t.Fatalf("destination %d was refused: %v", index, err)
		}
	}

	v4, err := engine.CountFiltersIn(key, wfp.Live, wfp.LayerAuthConnectV4)
	if err != nil {
		t.Fatal(err)
	}
	v6, err := engine.CountFiltersIn(key, wfp.Live, wfp.LayerAuthConnectV6)
	if err != nil {
		t.Fatal(err)
	}
	if v4 != 2+88 {
		t.Errorf("%d IPv4 filters, want two groups and 88 loose", v4)
	}
	if v6 != 1 {
		t.Errorf("%d IPv6 filters, want the ten IPv6 destinations in the first group", v6)
	}
	if len(set.held) != added {
		t.Errorf("the set holds %d destinations, want %d", len(set.held), added)
	}
}
