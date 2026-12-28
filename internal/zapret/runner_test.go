package zapret

import (
	"context"
	"errors"
	"testing"
)

func TestARefusedStartLetsGoOfTheSlot(t *testing.T) {
	store := &Store{Directory: t.TempDir(), Source: Release}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := store.Start(cancelled, Invocation{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled start answered %v, want the cancel first", err)
	}
	if _, err := store.Start(context.Background(), Invocation{}); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("the start after a cancel answered %v, want the missing component", err)
	}
	if _, err := store.Start(context.Background(), Invocation{}); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("the start after a refusal answered %v, want the missing component", err)
	}
}
