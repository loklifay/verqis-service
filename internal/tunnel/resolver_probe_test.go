package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"verqis.local/netkit/resolverprobe"
)

func TestAResolverIsNotProbedWithoutASession(t *testing.T) {
	manager := &Manager{}

	if _, err := manager.ProbeResolver(context.Background(), netip.MustParseAddr("172.29.172.254"), false); !errors.Is(err, ErrCannotProbe) {
		t.Fatalf("err = %v, want ErrCannotProbe", err)
	}
}

// silentResolverBackend asks a resolver that never answers, so only a context
// ends the question.
type silentResolverBackend struct{ *standingBackend }

func (silentResolverBackend) resolverAnswers(ctx context.Context, _ netip.Addr, _ bool) (bool, error) {
	<-ctx.Done()
	return answeredBy(resolverprobe.ErrSilent)
}

func (silentResolverBackend) lookupInTunnel(ctx context.Context, _ string, _ netip.AddrPort) (resolverprobe.Side, error) {
	<-ctx.Done()
	return resolverprobe.Side{Status: resolverprobe.StatusSilent}, nil
}

// A client that hung up is not answered for the rest of the deadline.
func TestADiagnosticEndsWithTheClientThatAskedForIt(t *testing.T) {
	manager := &Manager{active: silentResolverBackend{newStandingBackend(StateConnected)}}
	resolver := netip.MustParseAddr("172.29.172.254")
	gone, hangUp := context.WithCancel(context.Background())
	hangUp()

	began := time.Now()
	if answered, err := manager.ProbeResolver(gone, resolver, false); answered || err != nil {
		t.Errorf("the probe read as %v, %v", answered, err)
	}
	if _, err := manager.CompareResolvers(gone, "example.org", resolver); err != nil {
		t.Errorf("the comparison failed: %v", err)
	}
	if waited := time.Since(began); waited >= resolverProbeTimeout {
		t.Errorf("the diagnostics outlived their client by %v", waited)
	}
}

func TestSilenceIsAboutTheResolverAndAFailedSendAboutTheSession(t *testing.T) {
	if answered, err := answeredBy(nil); !answered || err != nil {
		t.Errorf("an answer read as %v, %v", answered, err)
	}
	if answered, err := answeredBy(resolverprobe.ErrSilent); answered || err != nil {
		t.Errorf("silence read as %v, %v", answered, err)
	}
	if _, err := answeredBy(errors.New("the question was not sent")); !errors.Is(err, ErrCannotProbe) {
		t.Errorf("a question that never left read as %v, want ErrCannotProbe", err)
	}
}
