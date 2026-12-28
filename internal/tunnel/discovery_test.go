package tunnel

import (
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// heldDiscovery runs the manager's discovery retries when the test says.
func heldDiscovery(t *testing.T, refusals int) (*Manager, *[]uint64, *[]func()) {
	t.Helper()
	manager, _ := managerWithOwnStores(t)
	var tried []uint64
	manager.startDiscovery = func(luid uint64) error {
		tried = append(tried, luid)
		if len(tried) <= refusals {
			return errors.New("the filter engine is busy")
		}
		return nil
	}
	var waiting []func()
	manager.discoveryRetry.Schedule = func(_ time.Duration, again func()) {
		waiting = append(waiting, again)
	}
	return manager, &tried, &waiting
}

func TestADiscoverySetRefusedForNowIsTriedAgainOnTheSameAdapter(t *testing.T) {
	manager, tried, waiting := heldDiscovery(t, 2)
	session := &adapterBackend{standingBackend: newStandingBackend(StateConnected), luid: 42}
	manager.active = session

	manager.guardDiscovery(session, 42)
	runRetries(waiting)

	if !slices.Equal(*tried, []uint64{42, 42, 42}) {
		t.Errorf("tried %v", *tried)
	}
}

func TestADiscoveryRetryEndsWithTheAdapterItWasFor(t *testing.T) {
	manager, tried, waiting := heldDiscovery(t, 1)
	session := &adapterBackend{standingBackend: newStandingBackend(StateConnected), luid: 42}
	manager.active = session

	manager.guardDiscovery(session, 42)
	session.luid = 43
	runRetries(waiting)

	if !slices.Equal(*tried, []uint64{42}) {
		t.Errorf("tried %v", *tried)
	}
}

func TestADiscoveryRetryMovesToTheAdapterRefusedLast(t *testing.T) {
	manager, tried, waiting := heldDiscovery(t, 2)
	session := &adapterBackend{standingBackend: newStandingBackend(StateConnected), luid: 42}
	manager.active = session

	manager.guardDiscovery(session, 42)
	session.luid = 43
	manager.guardDiscovery(session, 43)
	runRetries(waiting)

	if !slices.Equal(*tried, []uint64{42, 43, 43}) {
		t.Errorf("tried %v", *tried)
	}
}

func TestTheRoutesDoNotWaitForTheDiscoverySet(t *testing.T) {
	manager, _, _ := heldDiscovery(t, 0)
	session := &adapterBackend{standingBackend: newStandingBackend(StateConnected), luid: 42}
	manager.active = session
	asked, engineFree := make(chan uint64, 1), make(chan struct{})
	defer close(engineFree)
	manager.startDiscovery = func(luid uint64) error {
		asked <- luid
		<-engineFree
		return nil
	}

	ready := make(chan struct{})
	go func() {
		manager.noteAdapter(session, nil)
		close(ready)
	}()

	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("the adapter is held back until the set stands")
	}
	if luid := <-asked; luid != 42 {
		t.Errorf("the set went on adapter %d", luid)
	}
}

func TestADiscoverySetIsNotLaidOnceItsSessionIsGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, tried, _ := heldDiscovery(t, 0)
		session := &adapterBackend{standingBackend: newStandingBackend(StateConnected), luid: 42}
		manager.active = session

		manager.discoveryTurn.Lock()
		manager.guardDiscoveryBeside(session, 42)
		session.Stop()
		manager.discoveryTurn.Unlock()
		synctest.Wait()

		if len(*tried) != 0 {
			t.Errorf("the set went on %v after the session", *tried)
		}
	})
}
