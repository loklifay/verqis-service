package dnsroute

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/miekg/dns"

	"verqis.local/netkit/doh/dohtest"
)

func TestDNSRedirectsStayAtTheEncryptedResolver(t *testing.T) {
	dohtest.RedirectsStayAtTheResolver(t, func(t *testing.T) *http.Client {
		exchanger := newHTTPSExchanger(nil, 0, nil)
		t.Cleanup(exchanger.close)
		return exchanger.client
	})
}

// An HTTP/2 connection still busy with a question would carry the next ones
// too, over the path a network change took away.
func TestAQuestionAfterAResetDoesNotJoinOneStillAsked(t *testing.T) {
	resolver, certificate := startHTTPSResolver(t, "203.0.113.7", true)
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	exchanger := newHTTPSExchanger(roots, 5*time.Second, nil)
	t.Cleanup(exchanger.close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	ask := func(name string) {
		request := new(dns.Msg)
		request.SetQuestion(dns.Fqdn(name), dns.TypeA)
		go func() { _, _ = exchanger.exchange(ctx, request, resolver.address) }()
	}
	asked := func(count int64) {
		deadline := time.Now().Add(5 * time.Second)
		for resolver.questions.Load() < count {
			if time.Now().After(deadline) {
				t.Fatalf("the resolver heard %d questions, want %d", resolver.questions.Load(), count)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	ask("www.example.com")
	asked(1)
	exchanger.reset()
	ask("files.example.com")
	asked(2)

	if got := resolver.connections.Load(); got != 2 {
		t.Errorf("%d connections for a question either side of a reset, want two", got)
	}
}

func TestAHandshakeNobodyAnswersIsClosedWithItsQuestion(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no local port to listen on: %v", err)
	}
	defer listener.Close()
	const questions = 3
	closed := make(chan struct{}, questions)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				_, _ = io.Copy(io.Discard, connection)
				closed <- struct{}{}
			}()
		}
	}()
	exchanger := newHTTPSExchanger(nil, 50*time.Millisecond, nil)
	t.Cleanup(exchanger.close)

	for range questions {
		request := new(dns.Msg)
		request.SetQuestion("www.example.com.", dns.TypeA)
		if _, err := exchanger.exchange(context.Background(), request, listener.Addr().String()); err == nil {
			t.Fatal("a resolver that never finished the handshake answered")
		}
	}

	for count := range questions {
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatalf("%d of %d connections were closed, the rest are still in the handshake", count, questions)
		}
	}
}
