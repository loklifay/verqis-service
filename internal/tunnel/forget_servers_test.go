package tunnel

import (
	"os"
	"slices"
	"testing"
	"time"

	"verqis-service/internal/killswitch"
)

const (
	configOnGone   = `{"protocol":"awg","hostName":"198.51.100.7","sessionServerId":"gone","awg_config_data":{}}`
	configOnKept   = `{"protocol":"awg","hostName":"198.51.100.7","sessionServerId":"kept","awg_config_data":{}}`
	configBackGone = `{"protocol":"awg","hostName":"198.51.100.7","sessionServerId":"kept",` +
		`"networkBase":{"sessionServerId":"gone"},"awg_config_data":{}}`
)

// rememberedOn is a manager after its session on [raw] went down, kept to come back.
func rememberedOn(t *testing.T, raw string) (*Manager, string) {
	t.Helper()
	manager, data := managerWithOwnStores(t)
	manager.config = []byte(raw)
	manager.returnWanted = true
	manager.rememberSession()
	if _, err := os.Stat(lastSessionPath(data)); err != nil {
		t.Fatalf("the session was not written down: %v", err)
	}
	return manager, data
}

func TestASessionOnADeletedServerIsForgotten(t *testing.T) {
	for name, raw := range map[string]string{
		"raising it":      configOnGone,
		"returning to it": configBackGone,
	} {
		t.Run(name, func(t *testing.T) {
			manager, data := rememberedOn(t, raw)

			if err := manager.ForgetServers([]string{"gone"}); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if manager.config != nil {
				t.Errorf("the manager still carries %q", manager.config)
			}
			waitFor(t, "the remembered tunnel forgotten", func() bool {
				_, err := os.Stat(lastSessionPath(data))
				return os.IsNotExist(err)
			})
		})
	}
}

func TestAForgottenConfigIsNotHeldByWhatWasReadOffIt(t *testing.T) {
	for name, forget := range map[string]func(*Manager) error{
		"its server deleted": func(manager *Manager) error { return manager.ForgetServers([]string{"gone"}) },
		"a reset":            (*Manager).Forget,
	} {
		t.Run(name, func(t *testing.T) {
			manager, _ := rememberedOn(t, configOnGone)
			raw := manager.config
			manager.sessionIdentity(raw)
			if manager.identity.raw == nil {
				t.Fatal("the identity of the current config was not kept")
			}

			if err := forget(manager); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if manager.identity.raw != nil {
				t.Error("the config is still held")
			}
			// A status that took the config before it was forgotten ends after.
			if got := manager.sessionIdentity(raw); got.ServerID != "gone" {
				t.Errorf("the late status names %q", got.ServerID)
			}
			if manager.identity.raw != nil {
				t.Error("the late status holds the config again")
			}
		})
	}
}

func TestASessionOnlyOnDiskIsForgottenToo(t *testing.T) {
	manager, data := rememberedOn(t, configOnGone)
	next := managerOver(t, data, &recordingFilters{})
	manager.stopNetworkWatch()

	if err := next.ForgetServers([]string{"gone"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	waitFor(t, "the remembered tunnel forgotten", func() bool {
		_, err := os.Stat(lastSessionPath(data))
		return os.IsNotExist(err)
	})
}

func TestASessionOnAnotherServerIsKept(t *testing.T) {
	manager, data := rememberedOn(t, configOnKept)

	if err := manager.ForgetServers([]string{"gone"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if string(manager.config) != configOnKept {
		t.Errorf("the manager carries %q", manager.config)
	}
	if _, err := os.Stat(lastSessionPath(data)); err != nil {
		t.Errorf("the remembered tunnel is gone: %v", err)
	}
}

func TestASessionUpOnADeletedServerIsKept(t *testing.T) {
	manager, _ := rememberedOn(t, configOnGone)
	manager.active = &standing{state: StateConnected}

	if err := manager.ForgetServers([]string{"gone"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if string(manager.config) != configOnGone {
		t.Errorf("the live session lost its config: %q", manager.config)
	}
}

func TestAStartOnItsWayToADeletedServerIsKept(t *testing.T) {
	manager, _ := rememberedOn(t, configOnGone)
	manager.releasing = &heldStart{raw: []byte(configOnGone)}

	if err := manager.ForgetServers([]string{"gone"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if manager.releasing == nil || string(manager.config) != configOnGone {
		t.Errorf("the start a network let out was dropped, config %q", manager.config)
	}
}

func TestAPauseOnADeletedServerEndsWithoutComingBack(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	manager.config = []byte(configOnGone)
	if err := manager.Pause(time.Now().Add(5*time.Minute), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if err := manager.ForgetServers([]string{"gone"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !manager.PausedUntil().IsZero() {
		t.Error("the pause still promises to return to the deleted server")
	}
	if err := manager.ResumeNow(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if carrying(manager.active) {
		t.Error("the deleted server came back")
	}
}

func TestDeletingTheServerOfAnOwedRestartOpensTheSoftMode(t *testing.T) {
	for _, test := range []struct {
		deleted string
		events  []string
		owed    bool
	}{
		{"gone", []string{"block", "release"}, false},
		{"another", []string{"block"}, true},
	} {
		t.Run(test.deleted, func(t *testing.T) {
			manager, session, filters := restartingUnderSoft(t)
			manager.mutex.Lock()
			manager.config = []byte(configOnGone)
			manager.restarting = false
			manager.origin, manager.originToken = originRestart, manager.intent
			manager.mutex.Unlock()
			manager.noteFailure(session, ErrHandshakeTimeout)

			if err := manager.ForgetServers([]string{test.deleted}); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if !slices.Equal(filters.events, test.events) {
				t.Errorf("the filters went %v, want %v", filters.events, test.events)
			}
			if _, owed := manager.take(&manager.restartOwed); owed != test.owed {
				t.Errorf("the restart is owed: %v, want %v", owed, test.owed)
			}
		})
	}
}

func TestDeletingTheServerLeftForAnotherKeepsTheSwitchHeldClosed(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Off)
	manager.config = []byte(configOnGone)
	manager.StopForSwitch()

	if err := manager.ForgetServers([]string{"gone"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !slices.Equal(filters.events, []string{"block"}) {
		t.Errorf("the filters went %v before the next server was up", filters.events)
	}
}
