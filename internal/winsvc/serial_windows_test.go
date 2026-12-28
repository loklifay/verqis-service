package winsvc

import (
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"verqis-service/internal/within"
)

func TestAnInstallWaitsForTheOneUnderWay(t *testing.T) {
	name := `Local\VerqisInstallTest` + strconv.Itoa(int(windows.GetCurrentProcessId()))
	entered, release := make(chan struct{}), make(chan struct{})
	first := make(chan error, 1)
	go func() {
		first <- serializedBy(name, time.Second, func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	within.Receive(t, entered, "the first install starting")

	overlapped := false
	second := make(chan error, 1)
	go func() {
		second <- serializedBy(name, 5*time.Second, func() error {
			select {
			case <-release:
			default:
				overlapped = true
			}
			return nil
		})
	}()
	time.Sleep(100 * time.Millisecond)
	close(release)

	if err := within.Receive(t, first, "the first install ending"); err != nil {
		t.Fatal(err)
	}
	if err := within.Receive(t, second, "the second install ending"); err != nil {
		t.Fatal(err)
	}
	if overlapped {
		t.Error("the second install ran while the first was under way")
	}
}

func TestAnInstallGivesUpOnOneThatDoesNotEnd(t *testing.T) {
	name := `Local\VerqisInstallStuckTest` + strconv.Itoa(int(windows.GetCurrentProcessId()))
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	go func() {
		_ = serializedBy(name, time.Second, func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	within.Receive(t, entered, "the first install starting")

	ran := false
	err := serializedBy(name, 50*time.Millisecond, func() error {
		ran = true
		return nil
	})

	if err == nil || ran {
		t.Errorf("an install ran beside one under way: %v", err)
	}
}
