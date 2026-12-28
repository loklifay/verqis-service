package apptraffic

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// stat is a /proc/<pid>/stat line up to field [last], each field after the
// name spelled by its number, so field 22 reads "f22".
func stat(name string, last int) []byte {
	fields := []string{"1234", "(" + name + ")", "S"}
	for field := 4; field <= last; field++ {
		fields = append(fields, "f"+strconv.Itoa(field))
	}
	return []byte(strings.Join(fields, " ") + "\n")
}

func TestStartFieldIsCountedAfterTheName(t *testing.T) {
	for _, name := range []string{"bash", "Web Content", "a) (b", "x)"} {
		if got, ok := startField(stat(name, 52)); !ok || got != "f22" {
			t.Errorf("%q: got %q, %v; want f22", name, got, ok)
		}
	}
}

func TestStartFieldOfAShortLineIsNone(t *testing.T) {
	for _, line := range [][]byte{stat("bash", 21), []byte("1234 bash S 1"), nil} {
		if got, ok := startField(line); ok {
			t.Errorf("%q: got %q, want none", line, got)
		}
	}
	if got, ok := startField(stat("bash", 22)); !ok || got != "f22" {
		t.Errorf("a line ending at the field: got %q, %v", got, ok)
	}
}

func TestAnExecIsAnotherProcess(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	command := exec.Command(shell, "-c", "read line; exec sleep 30")
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	}()
	opened, err := openProcess(uint32(command.Process.Pid))
	if err != nil {
		t.Fatalf("the shell did not open: %v", err)
	}
	if opened.Exited() {
		t.Fatal("the shell read as exited before the exec")
	}

	if _, err := input.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !opened.Exited() {
		if time.Now().After(deadline) {
			t.Fatalf("%s still reads as itself after the exec", opened.Path())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
