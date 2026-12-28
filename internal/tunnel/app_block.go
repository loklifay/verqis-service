package tunnel

import (
	"net/netip"
	"slices"
	"time"

	"verqis-service/internal/jsondoc"
	"verqis-service/internal/logging"
)

// appBlock is the programs a session keeps off every network and the local
// networks they keep, none unless the session bypasses the local network.
type appBlock struct {
	programs []string
	networks []netip.Prefix

	// resumes is when the soonest paused program is blocked again, zero if none.
	resumes time.Time
}

// appBlockOf reads `blockedApps` as it stands at [now]. The client's [own]
// programs are never blocked, and a program `blockedAppsUntil` names a later
// moment for is let through until then.
func appBlockOf(raw []byte, own []string, now time.Time) appBlock {
	document, _ := jsondoc.Decode(raw)
	var block appBlock
	block.programs, block.resumes = blockedProgramsOf(document, own, now)
	if len(block.programs) > 0 && boolField(document, "bypassLocalNetwork") {
		block.networks = sessionLocalNetworksOf(document)
	}
	return block
}

// blockedProgramsOf is the programs of [appBlockOf] and when the soonest paused
// one is blocked again.
func blockedProgramsOf(document map[string]any, own []string, now time.Time) (blocked []string, resumes time.Time) {
	programs := stringList(document["blockedApps"])
	kept := slices.DeleteFunc(slices.Clone(programs), func(path string) bool {
		return slices.ContainsFunc(own, func(program string) bool { return samePath(program, path) })
	})
	if dropped := len(programs) - len(kept); dropped > 0 {
		logging.Printf("app block: %d of the client's own programs are never blocked and were left out", dropped)
	}
	pauses := pausesOf(document)
	kept = slices.DeleteFunc(kept, func(path string) bool {
		for program, until := range pauses {
			if !samePath(program, path) || !now.Before(until) {
				continue
			}
			if resumes.IsZero() || until.Before(resumes) {
				resumes = until
			}
			return true
		}
		return false
	})
	if len(kept) == 0 {
		return nil, resumes
	}
	return kept, resumes
}

// pausesOf reads `blockedAppsUntil`, a program to the Unix milliseconds its
// block resumes at.
func pausesOf(document map[string]any) map[string]time.Time {
	entries, _ := document["blockedAppsUntil"].(map[string]any)
	pauses := make(map[string]time.Time, len(entries))
	for program, value := range entries {
		number, ok := value.(interface{ Int64() (int64, error) })
		if !ok {
			continue
		}
		if millis, err := number.Int64(); err == nil {
			pauses[program] = time.UnixMilli(millis)
		}
	}
	return pauses
}

// applyAppBlock holds the session's programs on its adapter, and blocks a paused
// program again when its time is up. Without an adapter [Manager.noteAdapter] calls it later.
func (m *Manager) applyAppBlock(source backend) {
	m.appBlockPauses.Lock()
	defer m.appBlockPauses.Unlock()
	m.applyAppBlockLocked(source)
}

// applyAppBlockLocked reads the config and holds what it names in one step
// under [Manager.appBlockPauses], so a block read from an older config never
// lands after one read from a newer.
func (m *Manager) applyAppBlockLocked(source backend) {
	luid := source.adapterLUID()
	if luid == 0 {
		return
	}
	m.mutex.Lock()
	raw := m.config
	m.mutex.Unlock()
	block := appBlockOf(raw, m.ownPrograms, time.Now())
	m.holdAppBlock(luid, m.blockedPrograms(block.programs), block.networks)
	m.resumeAppBlockAtLocked(source, block.resumes)
}

// releaseAppBlock takes the block of a session gone down, and the timer of
// its soonest pause with it.
func (m *Manager) releaseAppBlock(source backend) {
	m.appBlockPauses.Lock()
	defer m.appBlockPauses.Unlock()
	m.resumeAppBlockAtLocked(source, time.Time{})
	m.blockedPrograms(nil)
	m.appBlock.Release()
}

// resumeAppBlockAtLocked replaces the timer of the soonest pause, a zero [at]
// only stops it. A timer already firing finds itself replaced.
func (m *Manager) resumeAppBlockAtLocked(source backend, at time.Time) {
	if m.appBlockResume != nil {
		m.appBlockResume.Stop()
		m.appBlockResume = nil
	}
	if at.IsZero() {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(time.Until(at), func() {
		m.appBlockPauses.Lock()
		defer m.appBlockPauses.Unlock()
		if m.appBlockResume == timer && m.current(source) {
			m.applyAppBlockLocked(source)
		}
	})
	m.appBlockResume = timer
}
