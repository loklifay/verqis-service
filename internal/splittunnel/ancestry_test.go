package splittunnel

import "testing"

func parentsAfterTrust(processes []Process) map[uint32]uint32 {
	trustParents(processes)
	parents := make(map[uint32]uint32, len(processes))
	for _, process := range processes {
		parents[process.ID] = process.ParentID
	}
	return parents
}

func TestAnOlderParentInTheSnapshotIsKept(t *testing.T) {
	parents := parentsAfterTrust([]Process{
		{ID: 10, ParentID: 0, Created: 100},
		{ID: 20, ParentID: 10, Created: 200},
	})

	if parents[20] != 10 {
		t.Errorf("parent of 20 = %d, want 10", parents[20])
	}
}

func TestAParentGoneFromTheSnapshotIsCleared(t *testing.T) {
	parents := parentsAfterTrust([]Process{{ID: 20, ParentID: 10, Created: 200}})

	if parents[20] != 0 {
		t.Errorf("parent of 20 = %d, want none", parents[20])
	}
}

// The PID of an exited parent went to a process started after the child.
func TestAParentYoungerThanItsChildIsARecycledPid(t *testing.T) {
	parents := parentsAfterTrust([]Process{
		{ID: 10, ParentID: 0, Created: 300},
		{ID: 20, ParentID: 10, Created: 200},
	})

	if parents[20] != 0 {
		t.Errorf("parent of 20 = %d, want none", parents[20])
	}
	if parents[10] != 0 {
		t.Errorf("parent of 10 = %d, want none", parents[10])
	}
}

func TestACycleIsBroken(t *testing.T) {
	processes := []Process{
		{ID: 10, ParentID: 30, Created: 100},
		{ID: 20, ParentID: 10, Created: 200},
		{ID: 30, ParentID: 20, Created: 300},
	}
	parents := parentsAfterTrust(processes)

	for id := range parents {
		seen := map[uint32]bool{}
		for current := id; current != 0; current = parents[current] {
			if seen[current] {
				t.Fatalf("the walk up from %d loops: %v", id, parents)
			}
			seen[current] = true
		}
	}
	if parents[20] != 10 || parents[30] != 20 {
		t.Errorf("parents = %v, want the older links kept", parents)
	}
}

func TestAProcessIsNotItsOwnParent(t *testing.T) {
	parents := parentsAfterTrust([]Process{{ID: 10, ParentID: 10, Created: 100}})

	if parents[10] != 0 {
		t.Errorf("parent of 10 = %d, want none", parents[10])
	}
}

func TestAnUnreadableTimeVouchesForNothing(t *testing.T) {
	parents := parentsAfterTrust([]Process{
		{ID: 10, ParentID: 0, Created: 0},
		{ID: 20, ParentID: 10, Created: 200},
		{ID: 30, ParentID: 20, Created: 0},
	})

	if parents[20] != 0 || parents[30] != 0 {
		t.Errorf("parents = %v, want both links cleared", parents)
	}
}
