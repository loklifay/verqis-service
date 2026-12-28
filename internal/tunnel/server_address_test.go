package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"verqis-service/internal/within"
)

func answering(addresses ...string) lookupFunc {
	return func(context.Context, string, []string) ([]netip.Addr, error) {
		found := make([]netip.Addr, 0, len(addresses))
		for _, address := range addresses {
			found = append(found, netip.MustParseAddr(address))
		}
		return found, nil
	}
}

func TestAServerNamedByHostIsWrittenAsTheAddressRankedFirst(t *testing.T) {
	got, err := serverAddress(context.Background(), "vpn.example", nil, answering("2001:db8::7", "203.0.113.7"))
	if err != nil || got != "2001:db8::7" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestTheResolversTheClientNamedReachTheLookup(t *testing.T) {
	var asked []string
	lookup := func(_ context.Context, _ string, named []string) ([]netip.Addr, error) {
		asked = named
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}

	if _, err := serverAddress(context.Background(), "vpn.example", []string{"tls://9.9.9.9"}, lookup); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "tls://9.9.9.9" {
		t.Fatalf("asked %v", asked)
	}
}

func TestAServerAddressIsNotLookedUp(t *testing.T) {
	failing := func(context.Context, string, []string) ([]netip.Addr, error) {
		return nil, errors.New("asked")
	}
	got, err := serverAddress(context.Background(), "::ffff:203.0.113.7", nil, failing)
	if err != nil || got != "203.0.113.7" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestASessionCalledOffBetweenLookupsStopsAsking(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	asked := 0
	failing := func(context.Context, string, []string) ([]netip.Addr, error) {
		asked++
		cancel()
		return nil, errors.New("nobody answered")
	}
	done := make(chan error, 1)
	go func() {
		_, err := serverAddress(ctx, "vpn.example", nil, failing)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errAbandoned) || asked != 1 {
			t.Fatalf("got %v after %d lookups", err, asked)
		}
	case <-time.After(serverPause / 2):
		t.Fatal("the pause between lookups outlived the session")
	}
}

func TestASessionCalledOffDuringALookupEndsIt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	asking := make(chan struct{})
	waiting := func(ctx context.Context, _ string, _ []string) ([]netip.Addr, error) {
		close(asking)
		<-ctx.Done()
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}
	done := make(chan error, 1)
	go func() {
		_, err := serverAddress(ctx, "vpn.example", nil, waiting)
		done <- err
	}()
	within.Receive(t, asking, "the lookup to be asked")
	cancel()
	if err := within.Receive(t, done, "the lookup to return"); !errors.Is(err, errAbandoned) {
		t.Fatalf("a late answer was taken: %v", err)
	}
}
