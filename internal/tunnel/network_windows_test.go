package tunnel

import (
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func TestAValueSetUnderAWatchedKeyIsHeard(t *testing.T) {
	path := `Software\VerqisWatchTest` + strconv.Itoa(int(windows.GetCurrentProcessId()))
	adapter, _, err := registry.CreateKey(registry.CURRENT_USER, path+`\Interfaces\{adapter}`, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = adapter.Close()
		_ = registry.DeleteKey(registry.CURRENT_USER, path+`\Interfaces\{adapter}`)
		_ = registry.DeleteKey(registry.CURRENT_USER, path+`\Interfaces`)
		_ = registry.DeleteKey(registry.CURRENT_USER, path)
	}()
	heard := make(chan struct{}, 4)

	stop, err := watchKeys(registry.CURRENT_USER, []string{path + `\Interfaces`}, func() { heard <- struct{}{} }, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for round := range 2 {
		if err := adapter.SetStringValue("NameServer", "9.9.9."+strconv.Itoa(round)); err != nil {
			t.Fatal(err)
		}
		select {
		case <-heard:
		case <-time.After(5 * time.Second):
			t.Fatalf("change %d of a resolver was not heard", round+1)
		}
	}
}

func TestTheKeysOfTheAdaptersResolversAreWatched(t *testing.T) {
	stop, err := watchKeys(registry.LOCAL_MACHINE, resolverKeys, func() {}, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	stop()
}

func TestTheNetworkIsSubscribedToAndLetGo(t *testing.T) {
	unsubscribe, err := subscribeToNetwork(func() {}, func() {})
	if err != nil {
		t.Fatal(err)
	}
	unsubscribe()
}

// testKeyPath names a key of this process under HKCU that [t] deletes after.
func testKeyPath(t *testing.T, name string) string {
	t.Helper()
	path := `Software\` + name + strconv.Itoa(int(windows.GetCurrentProcessId()))
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, path+`\Interfaces\{adapter}`)
		_ = registry.DeleteKey(registry.CURRENT_USER, path+`\Interfaces`)
		_ = registry.DeleteKey(registry.CURRENT_USER, path)
	})
	return path
}

func createAdapterKey(t *testing.T, path string) registry.Key {
	t.Helper()
	adapter, _, err := registry.CreateKey(registry.CURRENT_USER, path+`\Interfaces\{adapter}`, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adapter.Close() })
	return adapter
}

// heardWithin drains [heard] for [wait] and answers whether anything came.
func heardWithin(heard <-chan struct{}, wait time.Duration) bool {
	deadline := time.After(wait)
	got := false
	for {
		select {
		case <-heard:
			got = true
		case <-deadline:
			return got
		}
	}
}

// pausesTo hands each pause of the watch to [paused], to end when the test sends
// on it.
func pausesTo(paused chan<- chan time.Time) func(time.Duration) <-chan time.Time {
	return func(time.Duration) <-chan time.Time {
		resume := make(chan time.Time, 1)
		paused <- resume
		return resume
	}
}

func awaitPause(t *testing.T, paused <-chan chan time.Time) chan time.Time {
	t.Helper()
	select {
	case resume := <-paused:
		return resume
	case <-time.After(5 * time.Second):
		t.Fatal("a key that is not heard was not waited for")
		return nil
	}
}

func TestAResolverKeyThatOpensLaterIsHeardOnceItDoes(t *testing.T) {
	path := testKeyPath(t, "VerqisWatchLater")
	heard := make(chan struct{}, 16)
	paused := make(chan chan time.Time, 16)

	stop := keepWatchingKeys(registry.CURRENT_USER, []string{path + `\Interfaces`}, func() { heard <- struct{}{} },
		20*time.Millisecond, pausesTo(paused))
	defer stop()
	resume := awaitPause(t, paused)
	adapter := createAdapterKey(t, path)
	resume <- time.Now()

	if !heardWithin(heard, time.Second) {
		t.Fatal("the key that opened was not read again")
	}
	if err := adapter.SetStringValue("NameServer", "9.9.9.9"); err != nil {
		t.Fatal(err)
	}
	if !heardWithin(heard, time.Second) {
		t.Error("a resolver changed under the key that opened later was not heard")
	}
}

func TestAResolverKeyThatStopsBeingHeardIsWatchedAgain(t *testing.T) {
	path := testKeyPath(t, "VerqisWatchAgain")
	createAdapterKey(t, path)
	heard := make(chan struct{}, 16)
	paused := make(chan chan time.Time, 16)
	stop := keepWatchingKeys(registry.CURRENT_USER, []string{path + `\Interfaces`}, func() { heard <- struct{}{} },
		20*time.Millisecond, pausesTo(paused))
	defer stop()

	for _, key := range []string{path + `\Interfaces\{adapter}`, path + `\Interfaces`} {
		if err := registry.DeleteKey(registry.CURRENT_USER, key); err != nil {
			t.Fatal(err)
		}
	}
	resume := awaitPause(t, paused)
	for len(heard) > 0 {
		<-heard
	}
	adapter := createAdapterKey(t, path)
	resume <- time.Now()
	if !heardWithin(heard, time.Second) {
		t.Fatal("the key made again was not read again")
	}
	if err := adapter.SetStringValue("NameServer", "9.9.9.9"); err != nil {
		t.Fatal(err)
	}
	if !heardWithin(heard, time.Second) {
		t.Error("a resolver changed under the key made again was not heard")
	}
}
