package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"verqis.local/netkit/proxyport"
	"verqis.local/netkit/proxyport/porttest"
	"verqis.local/netkit/socks5"

	"verqis-service/internal/dnsroute"
)

var publicAddress = netip.MustParseAddr("203.0.113.7")
var privateAddress = netip.MustParseAddr("192.168.254.5")

func guestIn(t *testing.T, server *Server, name string, local bool) {
	t.Helper()
	if err := server.Admit(proxyport.Guest{ID: name, User: name, Password: "guest", Local: local}); err != nil {
		t.Fatalf("the guest was not let in: %v", err)
	}
}

func TestAGuestIsDialledAtNoPrivateAddressOfAName(t *testing.T) {
	far := porttest.EchoServer(t)
	for _, named := range []struct {
		name   string
		policy dnsroute.Rules
	}{
		{"by the default", dnsroute.Rules{Default: dnsroute.DirectionTunnel}},
		{"by its rule", dnsroute.NameRules([]dnsroute.Rule{
			{Kind: dnsroute.KindDomain, Value: "cdn.example.com", Direction: dnsroute.DirectionTunnel},
		}, dnsroute.DirectionBypass)},
	} {
		t.Run(named.name, func(t *testing.T) {
			way := &namedWay{to: far, answers: []netip.Addr{privateAddress, publicAddress}}
			server := serverOn(t, Policy{Names: named.policy}, way, way)
			guestIn(t, server, "anna", true)
			where := Target{Name: "cdn.example.com", Port: 443}

			if _, code := porttest.Speak(t, server.Address(), "anna", "guest", where); code != socks5.ReplySucceeded {
				t.Fatalf("the public address was answered %d", code)
			}
			if dialled := dialledAddresses(way); !slices.Equal(dialled, []netip.Addr{publicAddress}) {
				t.Errorf("dialled %v, want the public address alone", dialled)
			}

			way.answers = []netip.Addr{privateAddress}
			if _, code := porttest.Speak(t, server.Address(), "anna", "guest", where); code != socks5.ReplyNotAllowed {
				t.Errorf("a name of a private address was answered %d, want a refusal", code)
			}
			if _, code := porttest.Speak(t, server.Address(), "user", "secret", where); code != socks5.ReplySucceeded {
				t.Errorf("the owner was answered %d", code)
			}
		})
	}
}

func TestTheLocalNetworkOpensToTheGuestInvitedThere(t *testing.T) {
	way := &namedWay{to: porttest.EchoServer(t)}
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionBypass}}, nil, way)
	guestIn(t, server, "closed", false)
	guestIn(t, server, "open", true)

	for _, c := range []struct {
		user    string
		address netip.Addr
		want    byte
	}{
		{"closed", privateAddress, socks5.ReplyNotAllowed},
		{"open", privateAddress, socks5.ReplySucceeded},
		{"open", netip.MustParseAddr("127.0.0.1"), socks5.ReplyNotAllowed},
		{"closed", publicAddress, socks5.ReplySucceeded},
	} {
		if _, code := porttest.Speak(t, server.Address(), c.user, "guest", Target{Address: c.address, Port: 80}); code != c.want {
			t.Errorf("%s to %v was answered %d, want %d", c.user, c.address, code, c.want)
		}
	}
}

func TestTheDatagramsOfAGuestGoNowhereItMayNot(t *testing.T) {
	way := &namedWay{answers: []netip.Addr{privateAddress}}
	server := serverOn(t, Policy{Names: dnsroute.Rules{Default: dnsroute.DirectionTunnel}}, way, nil)
	lifetimes := make(chan context.Context, 1)
	server.Associate = func(ctx context.Context, control net.Conn, _ Target) {
		lifetimes <- ctx
		_, _ = io.Copy(io.Discard, control)
	}
	guestIn(t, server, "anna", true)
	connection, code := porttest.Knock(t, server.Address(), "anna", "guest")
	if code != socks5.ReplySucceeded {
		t.Fatalf("the guest was answered %d", code)
	}
	if _, err := connection.Write(porttest.Request(socks5.CommandAssociate, Target{Address: netip.IPv4Unspecified()})); err != nil {
		t.Fatalf("the request was not sent: %v", err)
	}
	session := newAssociation(<-lifetimes, server, nil, nil)
	t.Cleanup(session.close)

	allowed := Target{Address: publicAddress, Port: 443}
	if _, err := session.prepare(session.ctx, allowed); err != nil {
		t.Fatalf("a public address was refused: %v", err)
	}
	if _, ready := session.known(allowed); ready != socks5.Ready {
		t.Error("an address allowed once is asked about again")
	}
	for _, refused := range []Target{
		{Address: privateAddress, Port: 53},
		{Address: netip.MustParseAddr("127.0.0.1"), Port: 53},
		{Name: "nas.example.com", Port: 53},
	} {
		if _, ready := session.known(refused); ready == socks5.Ready {
			t.Errorf("%v is ready unasked", refused)
		}
		if _, err := session.prepare(session.ctx, refused); !errors.Is(err, errBlocked) {
			t.Errorf("%v was answered %v, want a refusal", refused, err)
		}
	}

	server.Revoke("anna")
	select {
	case <-session.ctx.Done():
	case <-time.After(5 * time.Second):
		t.Error("the association outlived the invitation")
	}
}
