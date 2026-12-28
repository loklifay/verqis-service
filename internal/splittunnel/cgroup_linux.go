package splittunnel

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"verqis-service/internal/bpf"
)

// CgroupRoot is a variable so a test can name a mount of its own.
var CgroupRoot = "/sys/fs/cgroup"

const groupName = "verqis-split"

// blockedGroupName holds the programs kept off the network, marked apart.
const blockedGroupName = "verqis-blocked"

var errNoCgroup2 = errors.New("no cgroup v2 hierarchy at /sys/fs/cgroup")

// cgroup2Mounted: a hybrid machine keeps v1 there and v2 under `unified`, and
// the marking program attaches to v2 only.
func cgroup2Mounted() bool {
	var stat unix.Statfs_t
	return unix.Statfs(CgroupRoot, &stat) == nil && stat.Type == unix.CGROUP2_SUPER_MAGIC
}

// group is the cgroup the chosen programs run in. Every socket a process in it
// creates carries the mark, and routing decides by the mark from the first
// packet, the source address included.
type group struct {
	name    string
	path    string
	program int

	// origins are the cgroups the processes came from, so they return to their systemd units.
	origins map[int]string
}

func openGroup(name string, mark uint32) (*group, error) {
	if !cgroup2Mounted() {
		return nil, errNoCgroup2
	}
	path := filepath.Join(CgroupRoot, name)
	if err := os.Mkdir(path, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	program, err := loadMarkProgram(mark)
	if err != nil {
		return nil, fmt.Errorf("the marking program did not load: %w", err)
	}
	if err := attachProgram(path, program); err != nil {
		unix.Close(program)
		return nil, fmt.Errorf("the marking program did not attach: %w", err)
	}
	return &group{name: name, path: path, program: program, origins: map[int]string{}}, nil
}

// move puts the whole process, every thread, into the group. Sockets it opened
// before keep their way out.
func (g *group) move(pid int) error {
	origin, _ := cgroupOf(pid)
	return g.moveFrom(origin, pid)
}

// moveFrom is [group.move] of a process read in [origin], empty where it was not read.
func (g *group) moveFrom(origin string, pid int) error {
	if origin != "" && !g.is(origin) {
		g.origins[pid] = origin
	}
	return os.WriteFile(filepath.Join(g.path, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0)
}

func (g *group) members() []int {
	return readPids(filepath.Join(g.path, "cgroup.procs"))
}

// is answers whether [path], as [cgroupOf] reads it, names this group.
func (g *group) is(path string) bool { return path == "/"+g.name }

// keep sends back every member [wanted], sorted, does not name.
func (g *group) keep(wanted []int) int {
	sent := 0
	for _, pid := range g.members() {
		if _, named := slices.BinarySearch(wanted, pid); !named {
			g.sendBack(pid)
			sent++
		}
	}
	return sent
}

func (g *group) sendBack(pid int) {
	target := CgroupRoot
	if origin, ok := g.origins[pid]; ok {
		target = filepath.Join(CgroupRoot, origin)
	}
	delete(g.origins, pid)
	if os.WriteFile(filepath.Join(target, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0) != nil {
		_ = os.WriteFile(filepath.Join(CgroupRoot, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0)
	}
}

// release stops the marking, sends each process back where it came from and
// removes the group. A process whose origin is gone goes to the root.
func (g *group) release() {
	_ = detachProgram(g.path, g.program)
	unix.Close(g.program)
	for _, pid := range g.members() {
		g.sendBack(pid)
	}
	_ = os.Remove(g.path)
}

// releaseLeftover empties a group a service that ended without its cleanup
// left: without the origins, its processes go to the root. Removing the group
// takes its program with it.
func releaseLeftover(name string) {
	path := filepath.Join(CgroupRoot, name)
	for _, pid := range readPids(filepath.Join(path, "cgroup.procs")) {
		_ = os.WriteFile(filepath.Join(CgroupRoot, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0)
	}
	_ = os.Remove(path)
}

// cgroupOf reads the v2 line of /proc/<pid>/cgroup, `0::/user.slice/...`.
func cgroupOf(pid int) (string, bool) {
	file, err := os.Open(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", false
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if path, ok := strings.CutPrefix(scanner.Text(), "0::"); ok {
			return path, true
		}
	}
	return "", false
}

func readPids(path string) []int {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var pids []int
	for _, field := range strings.Fields(string(content)) {
		if pid, err := strconv.Atoi(field); err == nil {
			pids = append(pids, pid)
		}
	}
	return pids
}

// bpf_sock.mark: bound_dev_if, family, type and protocol come before it.
const sockMarkOffset = 16

// loadMarkProgram assembles `ctx->mark = mark; return 1`, which lets every
// socket be created and marks it.
func loadMarkProgram(mark uint32) (int, error) {
	var program bpf.Assembler
	program.Op(bpf.OpMovImm, bpf.R2, 0, 0, int32(mark))
	program.Op(bpf.OpStoreW, bpf.R1, bpf.R2, sockMarkOffset, 0)
	program.Op(bpf.OpMovImm, bpf.R0, 0, 0, 1)
	program.Op(bpf.OpExit, 0, 0, 0, 0)
	instructions, err := program.Bytes()
	if err != nil {
		return -1, err
	}
	return bpf.LoadProgram(unix.BPF_PROG_TYPE_CGROUP_SOCK, unix.BPF_CGROUP_INET_SOCK_CREATE,
		"verqis_split", instructions)
}

// attachProgram replaces whatever a previous run attached: without
// BPF_F_ALLOW_MULTI a cgroup holds one program per hook.
func attachProgram(path string, program int) error {
	return bpf.Attach(path, program, unix.BPF_CGROUP_INET_SOCK_CREATE, 0)
}

func detachProgram(path string, program int) error {
	return bpf.Detach(path, program, unix.BPF_CGROUP_INET_SOCK_CREATE)
}
