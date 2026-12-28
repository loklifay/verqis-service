package guestfw

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

// The rules are for every guest of the machine, so a test run closes none that is in use:
// they stand for the moment between the two calls.
func TestTheRulesGoInOnceAndComeOut(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("not elevated, so the firewall of the guests is not to be written")
	}
	if err := Open(); err != nil {
		t.Fatalf("what an earlier run left did not come out: %v", err)
	}
	if err := Close(); errors.Is(err, ErrUnsupported) {
		t.Skip(err)
	} else if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Open() })

	if standing := count(t); standing != len(rules) {
		t.Errorf("%d rules stand, want %d", standing, len(rules))
	}
	if err := Close(); err != nil {
		t.Errorf("rules already in are refused: %v", err)
	}
	if err := Open(); err != nil {
		t.Fatal(err)
	}
	if standing := count(t); standing != 0 {
		t.Errorf("%d rules are left", standing)
	}
	if err := Open(); err != nil {
		t.Errorf("rules already out are refused: %v", err)
	}
}

func count(t *testing.T) (standing int) {
	t.Helper()
	if err := withServices(func(services *wbemServices) error {
		for _, rule := range rules {
			object, err := services.class(rule.path())
			if errors.Is(err, ErrUnsupported) {
				continue
			}
			if err != nil {
				return err
			}
			object.release()
			standing++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return standing
}
