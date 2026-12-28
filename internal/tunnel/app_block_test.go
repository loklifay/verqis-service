package tunnel

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"verqis-service/internal/parktest"
	"verqis-service/internal/route"
	"verqis-service/internal/within"
)

func blockingConfig(programs []string, bypass bool, networks string) []byte {
	listed := "["
	for index, program := range programs {
		if index > 0 {
			listed += ","
		}
		listed += fmt.Sprintf("%q", program)
	}
	return fmt.Appendf(nil, `{"protocol": "awg", "blockedApps": %s], "bypassLocalNetwork": %v, "localNetworks": %s}`,
		listed, bypass, networks)
}

func TestTheClientsOwnProgramsAreNeverBlocked(t *testing.T) {
	own := ownProgramsIn(t.TempDir())
	game := filepath.Join(t.TempDir(), "game")

	block := appBlockOf(blockingConfig([]string{own[0], game}, false, "[]"), own, time.Now())

	if !slices.Equal(block.programs, []string{game}) {
		t.Errorf("blocked %q", block.programs)
	}
	if only := appBlockOf(blockingConfig(own[:1], false, "[]"), own, time.Now()); only.programs != nil {
		t.Errorf("a list of the client alone blocked %q", only.programs)
	}
}

func TestABlockedProgramKeepsTheLocalNetworkOnlyWithTheBypass(t *testing.T) {
	game := []string{filepath.Join(t.TempDir(), "game")}

	if block := appBlockOf(blockingConfig(game, false, `["10.0.0.0/8"]`), nil, time.Now()); block.networks != nil {
		t.Errorf("without the bypass it keeps %v", block.networks)
	}
	named := appBlockOf(blockingConfig(game, true, `["10.0.0.0/8"]`), nil, time.Now())
	if !slices.Equal(named.networks, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}) {
		t.Errorf("with the bypass it keeps %v", named.networks)
	}
	if scopes := appBlockOf(blockingConfig(game, true, "[]"), nil, time.Now()); !slices.Equal(scopes.networks, route.LocalScopes()) {
		t.Errorf("with no set named it keeps %v", scopes.networks)
	}
}

func TestNoBlockedAppsIsNoBlock(t *testing.T) {
	if block := appBlockOf([]byte(`{"protocol": "awg", "bypassLocalNetwork": true}`), nil, time.Now()); block.programs != nil || block.networks != nil {
		t.Errorf("read %+v", block)
	}
}

func TestAProgramLetThroughForAWhileIsBlockedAgainWhenItsTimeIsUp(t *testing.T) {
	game, chat := filepath.Join(t.TempDir(), "game"), filepath.Join(t.TempDir(), "chat")
	now := time.UnixMilli(1_800_000_000_000)
	soon, later := now.Add(5*time.Minute), now.Add(15*time.Minute)
	raw := fmt.Appendf(nil, `{"protocol": "awg", "blockedApps": [%q, %q], "blockedAppsUntil": {%q: %d, %q: %d}}`,
		game, chat, game, soon.UnixMilli(), chat, later.UnixMilli())

	if paused := appBlockOf(raw, nil, now); paused.programs != nil || !paused.resumes.Equal(soon) {
		t.Errorf("while both are let through it blocks %q and resumes at %v", paused.programs, paused.resumes)
	}
	if one := appBlockOf(raw, nil, soon); !slices.Equal(one.programs, []string{game}) || !one.resumes.Equal(later) {
		t.Errorf("once the first pause is up it blocks %q and resumes at %v", one.programs, one.resumes)
	}
	if both := appBlockOf(raw, nil, later); len(both.programs) != 2 || !both.resumes.IsZero() {
		t.Errorf("once both are up it blocks %q and resumes at %v", both.programs, both.resumes)
	}
}

func TestAPauseThatEndsAsANewOneIsTakenLeavesTheNewOneStanding(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	game := filepath.Join(t.TempDir(), "game")
	pausedUntil := func(until time.Time) []byte {
		return fmt.Appendf(nil, `{"protocol": "awg", "blockedApps": [%q], "blockedAppsUntil": {%q: %d}}`,
			game, game, until.UnixMilli())
	}
	session := &adapted{stopping{standing: standing{state: StateConnected}, stopped: make(chan struct{})}}
	manager.active = session
	manager.config = pausedUntil(time.Now().Add(250 * time.Millisecond))
	var mutex sync.Mutex
	var held [][]string
	var calls int
	ending, ended, landed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	manager.holdAppBlock = func(_ uint64, programs []string, _ []netip.Prefix) {
		mutex.Lock()
		calls++
		first := calls == 2
		mutex.Unlock()
		if first {
			close(ending)
			<-ended
		}
		mutex.Lock()
		held = append(held, programs)
		mutex.Unlock()
		if first {
			close(landed)
		}
	}
	manager.applyAppBlock(session)
	select {
	case <-ending:
	case <-time.After(5 * time.Second):
		t.Fatal("the first pause never ended")
	}

	manager.mutex.Lock()
	manager.config = pausedUntil(time.Now().Add(time.Hour))
	manager.mutex.Unlock()
	taken := make(chan struct{})
	go func() {
		defer close(taken)
		manager.applyAppBlock(session)
	}()
	parktest.Wait(t, "(*Manager).applyAppBlock(", taken)
	close(ended)
	within.Receive(t, taken, "the second pass to return")
	within.Receive(t, landed, "the second block to land")

	mutex.Lock()
	last := held[len(held)-1]
	mutex.Unlock()
	if len(last) != 0 {
		t.Errorf("the block holds %q while the new pause lets it through", last)
	}
	manager.appBlockPauses.Lock()
	resume := manager.appBlockResume
	manager.appBlockPauses.Unlock()
	if resume == nil {
		t.Error("nothing blocks the program again once the new pause is up")
	}
}
