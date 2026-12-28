package splittunnel

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
)

// fakeProc lays out a /proc of its own and points ProcRoot at it.
func fakeProc(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	previous := ProcRoot
	ProcRoot = root
	t.Cleanup(func() { ProcRoot = previous })
	return root
}

func writeProcess(t *testing.T, root string, id int, executable, cmdline, status string) {
	t.Helper()
	directory := filepath.Join(root, strconv.Itoa(id))
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if executable != "" {
		if err := os.Symlink(executable, filepath.Join(directory, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{"cmdline": cmdline, "status": status} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProcessesReadTheScriptTheParentAndTheRealUser(t *testing.T) {
	root := fakeProc(t)
	files := t.TempDir()
	interpreter := filepath.Join(files, "python3")
	script := filepath.Join(files, "tool.py")
	data := filepath.Join(files, "data.txt")
	for path, content := range map[string]string{interpreter: "\x7fELF", script: "#!/usr/bin/env python3\n", data: "plain"} {
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	writeProcess(t, root, 10, interpreter, interpreter+"\x00"+script+"\x00--verbose\x00", "Name:\tpython3\nUid:\t1000\t0\t0\t0\nPPid:\t1\n")
	writeProcess(t, root, 11, interpreter, interpreter+"\x00"+data+"\x00", "PPid:\t10\nUid:\t1001\t1001\t1001\t1001\n")
	writeProcess(t, root, 12, interpreter, interpreter+"\x00-c\x00", "PPid:\t10\n")
	writeProcess(t, root, 13, interpreter, interpreter, "Uid:\t0\t0\t0\t0\nPPid:\t11\n")
	writeProcess(t, root, 14, "", "", "PPid:\t2\n")

	got := processes()

	want := []linuxProcess{
		{id: 10, parent: 1, programs: []string{interpreter, script}, owner: 1000},
		{id: 11, parent: 10, programs: []string{interpreter}, owner: 1001},
		{id: 12, parent: 10, programs: []string{interpreter}},
		{id: 13, parent: 11, programs: []string{interpreter}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestARunningProgramIsListedOnceAsItsFirstProcessRunsIt(t *testing.T) {
	root := fakeProc(t)
	if _, err := RunningPrograms(); !errors.Is(err, ErrNoProcesses) {
		t.Fatalf("an empty machine answered %v", err)
	}
	const editor, shell = "/usr/bin/editor", "/usr/bin/shell"
	writeProcess(t, root, 10, shell, shell, "PPid:\t1\nUid:\t0\t0\t0\t0\n")
	writeProcess(t, root, 11, shell, shell, "PPid:\t10\nUid:\t1000\t1000\t1000\t1000\n")
	writeProcess(t, root, 12, editor, editor, "PPid:\t11\nUid:\t1000\t1000\t1000\t1000\n")
	writeProcess(t, root, 13, "", "", "PPid:\t2\nUid:\t0\t0\t0\t0\n")

	got, err := RunningPrograms()
	if err != nil {
		t.Fatal(err)
	}

	want := []Program{{Path: editor, Name: "editor"}, {Path: shell, Name: "shell", System: true}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
