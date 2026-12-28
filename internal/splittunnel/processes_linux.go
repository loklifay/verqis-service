package splittunnel

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ProcRoot is a variable so a test can lay out a /proc of its own.
var ProcRoot = "/proc"

// firstUserID: lower ones belong to the system's own accounts, whose programs the
// picker hides by default.
const firstUserID = 1000

// linuxProcess is a process as the split needs it: the files it may be known
// by and its parent.
type linuxProcess struct {
	id       int
	parent   int
	programs []string
	owner    int
}

func processes() []linuxProcess {
	var found []linuxProcess
	eachProgram(func(id int, programs []string) {
		parent, owner := statusOf(id)
		found = append(found, linuxProcess{id: id, parent: parent, programs: programs, owner: owner})
	})
	return found
}

// eachProgram visits every process under ProcRoot with what [programsOf] names it by.
// Kernel threads have no program and are left out.
func eachProgram(visit func(id int, programs []string)) {
	entries, err := os.ReadDir(ProcRoot)
	if err != nil {
		return
	}
	for _, entry := range entries {
		id, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if programs := programsOf(id); len(programs) > 0 {
			visit(id, programs)
		}
	}
}

// programsOf answers the executable, and for a script the script: the kernel
// names the interpreter as the executable and passes the script's path second.
func programsOf(id int) []string {
	directory := filepath.Join(ProcRoot, strconv.Itoa(id))
	executable, err := os.Readlink(filepath.Join(directory, "exe"))
	if err != nil {
		return nil
	}
	programs := []string{strings.TrimSuffix(executable, " (deleted)")}
	if script := scriptOf(directory); script != "" {
		programs = append(programs, script)
	}
	return programs
}

func scriptOf(directory string) string {
	content, err := os.ReadFile(filepath.Join(directory, "cmdline"))
	if err != nil {
		return ""
	}
	_, rest, found := bytes.Cut(content, []byte{0})
	if !found || !bytes.HasPrefix(rest, []byte("/")) {
		return ""
	}
	second, _, _ := bytes.Cut(rest, []byte{0})
	path, err := filepath.EvalSymlinks(string(second))
	if err != nil || !startsWithShebang(path) {
		return ""
	}
	return path
}

func startsWithShebang(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	head := make([]byte, 2)
	_, err = io.ReadFull(file, head)
	return err == nil && string(head) == "#!"
}

// statusOf reads the parent and the real user from /proc/<pid>/status.
func statusOf(id int) (parent, owner int) {
	file, err := os.Open(filepath.Join(ProcRoot, strconv.Itoa(id), "status"))
	if err != nil {
		return 0, 0
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	var sawParent, sawOwner bool
	for !(sawParent && sawOwner) && scanner.Scan() {
		key, value, found := bytes.Cut(scanner.Bytes(), []byte(":"))
		if !found {
			continue
		}
		switch string(key) {
		case "PPid":
			parent, sawParent = firstNumber(value), true
		case "Uid":
			owner, sawOwner = firstNumber(value), true
		}
	}
	return parent, owner
}

// firstNumber reads the first of the whitespace-separated numbers of a status
// field, 0 where there is none.
func firstNumber(value []byte) int {
	fields := bytes.Fields(value)
	if len(fields) == 0 {
		return 0
	}
	number, _ := strconv.Atoi(string(fields[0]))
	return number
}

// withDescendants answers the processes [chosen] picks and every process below
// them: a child started before the move stays where it was born.
func withDescendants(all []linuxProcess, chosen func(linuxProcess) bool) []int {
	children := map[int][]int{}
	var roots []int
	for _, process := range all {
		children[process.parent] = append(children[process.parent], process.id)
		if chosen(process) {
			roots = append(roots, process.id)
		}
	}
	seen := map[int]bool{}
	var picked []int
	for len(roots) > 0 {
		id := roots[len(roots)-1]
		roots = roots[:len(roots)-1]
		if seen[id] {
			continue
		}
		seen[id] = true
		picked = append(picked, id)
		roots = append(roots, children[id]...)
	}
	sort.Ints(picked)
	return picked
}

// RunningPrograms lists every program running now, each once, by name. The first
// process of a program says whose it is.
func RunningPrograms() ([]Program, error) {
	byPath := map[string]Program{}
	eachProgram(func(id int, programs []string) {
		path := programs[len(programs)-1]
		if _, seen := byPath[path]; seen {
			return
		}
		_, owner := statusOf(id)
		byPath[path] = Program{Path: path, Name: filepath.Base(path), System: owner < firstUserID}
	})
	if len(byPath) == 0 {
		return nil, ErrNoProcesses
	}
	programs := make([]Program, 0, len(byPath))
	for _, program := range byPath {
		programs = append(programs, program)
	}
	sort.Slice(programs, func(left, right int) bool {
		if programs[left].Name != programs[right].Name {
			return programs[left].Name < programs[right].Name
		}
		return programs[left].Path < programs[right].Path
	})
	return programs, nil
}
