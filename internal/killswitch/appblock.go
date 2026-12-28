//go:build windows || linux

package killswitch

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"verqis-service/internal/logging"
)

// AppBlockState is what the block of the programs without internet does now.
type AppBlockState string

const (
	// No program is named, or no session's adapter is up.
	AppBlockOff AppBlockState = ""

	AppBlockActive AppBlockState = "active"

	// The set would not install or come off, or none of the programs could be
	// named.
	AppBlockFailed AppBlockState = "failed"

	// The kernel cannot tell the programs' sockets apart: Linux without cgroup v2
	// or BPF.
	AppBlockUnsupported AppBlockState = "unsupported"
)

// ProgramMarker marks the blocked programs' sockets for the Linux rules, an empty list ends it,
// and answers how many it could name. A kernel that cannot mark answers [errors.ErrUnsupported].
type ProgramMarker interface {
	Block(paths []string) (int, error)
}

// appBlockSet holds the filters of one platform.
type appBlockSet interface {
	// install replaces what stands with no gap and answers how many it named.
	install(plan []blockFilter) (int, error)
	release() error

	// refused counts drops since the rules went in, false where nothing does.
	refused() (int64, bool)
}

// AppBlock keeps the chosen programs off every network while a session's adapter is up.
// It is a set of its own: its loopback and local network permits must not open what a
// refusal closes, and its block beats every other set's permits.
type AppBlock struct {
	mutex   sync.Mutex
	set     appBlockSet
	session *appBlockSession
	applied []blockFilter
	state   AppBlockState
	named   int
	retry   setRetry

	// short is a set that left out programs it could not name. [missing] retries it a few times.
	short        bool
	missing      setRetry
	missingTries int
}

// missingTriesMost bounds the retries of one plan that stays short.
const missingTriesMost = 8

// AppBlockReport is what the diagnostics snapshot says, without paths.
type AppBlockReport struct {
	Programs int

	// RefusedPackets counts what the set dropped since it went in, when Counted.
	RefusedPackets int64
	Counted        bool
}

type appBlockSession struct {
	tunnel   uint64
	programs []string
	networks []netip.Prefix
}

func NewAppBlock(marker ProgramMarker) *AppBlock {
	return &AppBlock{set: newAppBlockSet(marker)}
}

// Sweep takes down a set a previous run left: nftables keeps a table after its
// process is gone.
func (b *AppBlock) Sweep() {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	if err := b.set.release(); err != nil {
		logging.Printf("app block: what an earlier run left did not come off: %v", err)
	}
}

// Hold blocks [programs] on the session's adapter and keeps [networks] reachable for them,
// empty when the session does not bypass the local network. Each call replaces the last.
func (b *AppBlock) Hold(tunnel uint64, programs []string, networks []netip.Prefix) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.session = &appBlockSession{
		tunnel:   tunnel,
		programs: slices.Clone(programs),
		networks: slices.Clone(networks),
	}
	b.reconcileLocked()
}

// Release is the session gone.
func (b *AppBlock) Release() {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.session = nil
	b.reconcileLocked()
}

// Report answers false while no set stands.
func (b *AppBlock) Report() (AppBlockReport, bool) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	if b.applied == nil {
		return AppBlockReport{}, false
	}
	refused, counted := b.set.refused()
	return AppBlockReport{Programs: b.named, RefusedPackets: refused, Counted: counted}, true
}

func (b *AppBlock) State() AppBlockState {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.state
}

// Shortfall answers how many of the asked programs an active set names, and
// false while it names them all.
func (b *AppBlock) Shortfall() (named, asked int, short bool) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	if b.state != AppBlockActive || !b.short {
		return 0, 0, false
	}
	return b.named, len(blockedPrograms(b.applied)), true
}

func (b *AppBlock) reconcileLocked() {
	var plan []blockFilter
	if b.session != nil {
		plan = planAppBlock(b.session.programs, b.session.tunnel, b.session.networks)
	}
	if len(plan) == 0 {
		if b.applied == nil {
			b.state = AppBlockOff
			return
		}
		if err := b.set.release(); err != nil {
			b.state = AppBlockFailed
			logging.Printf("app block: the filters did not come off, trying again in %v: %v",
				b.retry.after(&b.mutex, b.reconcileLocked), err)
			return
		}
		b.applied = nil
		b.state = AppBlockOff
		b.short = false
		b.retry.Settled()
		logging.Printf("app block: the programs have their network back")
		return
	}
	samePlan := slices.EqualFunc(plan, b.applied, sameFilter)
	if b.state == AppBlockActive && samePlan && !b.short {
		return
	}
	if !samePlan {
		b.missingTries = 0
	}
	named, err := b.set.install(plan)
	if errors.Is(err, errors.ErrUnsupported) {
		b.state = AppBlockUnsupported
		logging.Printf("app block: the %d programs keep their network: %v", len(b.session.programs), err)
		return
	}
	if err != nil {
		b.state = AppBlockFailed
		logging.Printf("app block: the %d programs keep their network, trying again in %v: %v",
			len(b.session.programs), b.retry.after(&b.mutex, b.reconcileLocked), err)
		return
	}
	b.applied = plan
	b.named = named
	b.state = AppBlockActive
	b.retry.Settled()
	logging.Printf("app block: %d filters keep %d of %d programs off the network, %d local networks excepted",
		len(plan), named, len(b.session.programs), len(b.session.networks))
	b.short = named < len(blockedPrograms(plan))
	if !b.short {
		b.missing.Settled()
		b.missingTries = 0
		return
	}
	if b.missingTries < missingTriesMost {
		b.missingTries++
		logging.Printf("app block: the programs left out are tried again in %v", b.missing.after(&b.mutex, b.reconcileLocked))
	}
}

// Inside the set's own sublayer the heaviest match decides: what goes into the
// tunnel stays blocked though its address is local, as a connected-only local
// network the network under the tunnel lacks is routed there.
const (
	weightBlockProgram          = 0
	weightPermitProgramNetwork  = 12
	weightBlockProgramTunnel    = 13
	weightPermitProgramLoopback = 14
)

// planAppBlock blocks [programs] both ways in both families and lets them reach
// the machine itself and the local [networks]. No program, no filters.
func planAppBlock(programs []string, tunnelLUID uint64, networks []netip.Prefix) []blockFilter {
	if len(programs) == 0 {
		return nil
	}
	filters := make([]blockFilter, 0, 16)
	for _, family := range []dnsFamily{familyV4, familyV6} {
		ofThisFamily := ofFamily(validPrefixes(networks...), family)
		for _, inbound := range []bool{false, true} {
			filters = append(filters,
				blockFilter{
					Name:    fmt.Sprintf("Verqis: block the programs without internet (%s, %s)", family, wayOf(inbound)),
					Family:  family,
					Inbound: inbound,
					Weight:  weightBlockProgram,
					Match:   matchEverything,
					Blocked: slices.Clone(programs),
				},
				blockFilter{
					Name:    fmt.Sprintf("Verqis: permit loopback to the programs without internet (%s, %s)", family, wayOf(inbound)),
					Family:  family,
					Inbound: inbound,
					Permit:  true,
					Weight:  weightPermitProgramLoopback,
					Match:   matchLocalTraffic,
					Blocked: slices.Clone(programs),
				},
			)
			if len(ofThisFamily) == 0 {
				continue
			}
			filters = append(filters, blockFilter{
				Name: fmt.Sprintf("Verqis: permit %d local networks to the programs without internet (%s, %s)",
					len(ofThisFamily), family, wayOf(inbound)),
				Family:   family,
				Inbound:  inbound,
				Permit:   true,
				Weight:   weightPermitProgramNetwork,
				Match:    matchNetwork,
				Networks: ofThisFamily,
				Blocked:  slices.Clone(programs),
			})
			if tunnelLUID != 0 {
				filters = append(filters, blockFilter{
					Name:    fmt.Sprintf("Verqis: block the tunnel to the programs without internet (%s, %s)", family, wayOf(inbound)),
					Family:  family,
					Inbound: inbound,
					Weight:  weightBlockProgramTunnel,
					Match:   matchTunnel,
					Tunnel:  tunnelLUID,
					Blocked: slices.Clone(programs),
				})
			}
		}
	}
	return filters
}

// blockedPrograms are the programs [plan] holds, each once.
func blockedPrograms(plan []blockFilter) []string {
	var programs []string
	for _, filter := range plan {
		for _, program := range filter.Blocked {
			if !slices.Contains(programs, program) {
				programs = append(programs, program)
			}
		}
	}
	return programs
}
