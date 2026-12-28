package splittunnel

// trustParents clears every parent link the snapshot cannot vouch for. A parent
// absent from the snapshot, or created no earlier than its child, is a recycled
// PID. A cycle of those keeps the driver's walk up the tree from ending (upstream #3099).
func trustParents(processes []Process) {
	created := make(map[uint32]uint64, len(processes))
	for _, process := range processes {
		created[process.ID] = process.Created
	}
	for index := range processes {
		process := &processes[index]
		parent, found := created[process.ParentID]
		if !found || parent == 0 || process.Created == 0 || parent >= process.Created {
			process.ParentID = 0
		}
	}
}
