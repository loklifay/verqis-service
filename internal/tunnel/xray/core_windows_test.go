package xray

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"

	"verqis-service/internal/geostore"
	"verqis-service/internal/parktest"
	"verqis-service/internal/route"
	"verqis-service/internal/within"
)

// The proxy mode relies on the core's SOCKS inbound serving HTTP with the same
// accounts, the only way in for Chromium.
func TestTheCoreAnswersHTTPOnTheSocksPortWithThePassword(t *testing.T) {
	far := echo(t)
	port := freePort(t)
	document := fmt.Sprintf(`{
	  "log": {"loglevel": "none"},
	  "inbounds": [{
	    "protocol": "socks", "listen": "127.0.0.1", "port": %d,
	    "settings": {"auth": "password", "accounts": [{"user": "user", "pass": "secret"}]}
	  }],
	  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
	}`, port)
	core, err := StartCore(&Config{Document: []byte(document), SocksPort: port, OutboundTags: []string{"direct"}})
	if err != nil {
		t.Fatalf("the core did not start: %v", err)
	}
	t.Cleanup(core.Close)

	connect := func(credentials string) (int, net.Conn) {
		t.Helper()
		connection, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatalf("the port did not answer: %v", err)
		}
		t.Cleanup(func() { connection.Close() })
		if err = connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatalf("no deadline: %v", err)
		}
		head := "CONNECT " + far + " HTTP/1.1\r\nHost: " + far + "\r\n"
		if credentials != "" {
			head += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(credentials)) + "\r\n"
		}
		if _, err = io.WriteString(connection, head+"\r\n"); err != nil {
			t.Fatalf("the request was not sent: %v", err)
		}
		response, err := http.ReadResponse(bufio.NewReader(connection), nil)
		if err != nil {
			t.Fatalf("no answer to the request: %v", err)
		}
		return response.StatusCode, connection
	}

	if code, _ := connect(""); code != http.StatusProxyAuthRequired {
		t.Errorf("a caller without the password was answered %d, want 407", code)
	}
	if code, _ := connect("user:guess"); code == http.StatusOK {
		t.Error("a wrong password was let through")
	}
	code, connection := connect("user:secret")
	if code != http.StatusOK {
		t.Fatalf("the right password was answered %d, want 200", code)
	}
	if _, err = connection.Write([]byte("hello")); err != nil {
		t.Fatalf("nothing was sent: %v", err)
	}
	echoed := make([]byte, 5)
	if _, err = io.ReadFull(connection, echoed); err != nil || string(echoed) != "hello" {
		t.Errorf("the flow came back as %q: %v", echoed, err)
	}
}

// The core's own Close stops only its listeners: a program connected before the
// proxy mode was switched off would keep going through the server.
func TestAStoppedCoreRelaysNothingItWasRelaying(t *testing.T) {
	far := echo(t)
	port := freePort(t)
	document := fmt.Sprintf(`{
	  "log": {"loglevel": "none"},
	  "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": %d, "settings": {"auth": "noauth"}}],
	  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
	}`, port)
	core, err := StartCore(&Config{Document: []byte(document), SocksPort: port, OutboundTags: []string{"direct"}})
	if err != nil {
		t.Fatalf("the core did not start: %v", err)
	}
	t.Cleanup(core.Close)

	connection, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("the port did not answer: %v", err)
	}
	t.Cleanup(func() { connection.Close() })
	if err = connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("no deadline: %v", err)
	}
	if _, err = io.WriteString(connection, "CONNECT "+far+" HTTP/1.1\r\nHost: "+far+"\r\n\r\n"); err != nil {
		t.Fatalf("the request was not sent: %v", err)
	}
	reader := bufio.NewReader(connection)
	if _, err = http.ReadResponse(reader, nil); err != nil {
		t.Fatalf("no answer to the request: %v", err)
	}
	if _, err = connection.Write([]byte("hello")); err != nil {
		t.Fatalf("nothing was sent: %v", err)
	}
	if _, err = io.ReadFull(reader, make([]byte, 5)); err != nil {
		t.Fatalf("nothing came back before the stop: %v", err)
	}

	core.Close()

	_, err = connection.Write([]byte("again"))
	if err == nil {
		_, err = io.ReadFull(reader, make([]byte, 5))
	}
	if err == nil {
		t.Error("the flow still went through after the core stopped")
	}
}

// What the network answers through freedom is traffic, but no word from the
// server.
func TestTrafficPastTheServerIsNotTheServerAnswering(t *testing.T) {
	far := echo(t)
	port := freePort(t)
	document := fmt.Sprintf(`{
	  "log": {"loglevel": "none"},
	  "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": %d, "settings": {"auth": "noauth"}}],
	  "outbounds": [{"protocol": "freedom", "tag": "direct"}],
	  "stats": {},
	  "policy": {"system": {"statsOutboundUplink": true, "statsOutboundDownlink": true}}
	}`, port)
	core, err := StartCore(&Config{Document: []byte(document), SocksPort: port, OutboundTags: []string{"direct"}})
	if err != nil {
		t.Fatalf("the core did not start: %v", err)
	}
	t.Cleanup(core.Close)

	connection, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("the port did not answer: %v", err)
	}
	t.Cleanup(func() { connection.Close() })
	if err = connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("no deadline: %v", err)
	}
	if _, err = io.WriteString(connection, "CONNECT "+far+" HTTP/1.1\r\nHost: "+far+"\r\n\r\n"); err != nil {
		t.Fatalf("the request was not sent: %v", err)
	}
	if _, err = http.ReadResponse(bufio.NewReader(connection), nil); err != nil {
		t.Fatalf("no answer to the request: %v", err)
	}
	if _, err = connection.Write([]byte("hello")); err != nil {
		t.Fatalf("nothing was sent: %v", err)
	}
	if _, err = io.ReadFull(connection, make([]byte, 5)); err != nil {
		t.Fatalf("nothing came back: %v", err)
	}

	if _, received := core.Traffic(); received == 0 {
		t.Error("the core counted nothing coming back through freedom")
	}
	if sent, received := core.RemoteTraffic(); sent != 0 || received != 0 {
		t.Errorf("freedom traffic counted as the server's: %d sent, %d received", sent, received)
	}
}

// The outbound counts nothing before it has dialled, so the port's counter is
// what shows traffic to a dead server. TEST-NET drops the dial as a dead server does.
func TestWhatIsAskedOfADeadServerIsCounted(t *testing.T) {
	far := echo(t)
	port := freePort(t)
	document := fmt.Sprintf(`{
	  "log": {"loglevel": "none"},
	  "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": %d, "settings": {"auth": "noauth"}, "tag": %q}],
	  "outbounds": [
	    {"protocol": "vless", "tag": "proxy", "settings": {"address": "192.0.2.1", "port": 443, "id": "4c1bd0f4-8a5f-4d0f-9c1e-0f5f8b6a2c31", "encryption": "none"},
	      "streamSettings": {"security": "tls"}},
	    {"protocol": "freedom", "tag": "direct"}
	  ],
	  "routing": {"rules": [{"type": "field", "port": %q, "outboundTag": "direct"}]},
	  "stats": {},
	  "policy": {"system": {"statsOutboundUplink": true, "statsOutboundDownlink": true, "statsInboundUplink": true}}
	}`, port, inboundTag, far[strings.LastIndex(far, ":")+1:])
	core, err := StartCore(&Config{
		Document:     []byte(document),
		SocksPort:    port,
		OutboundTags: []string{"proxy", "direct"},
		RemoteTags:   []string{"proxy"},
		InboundTag:   inboundTag,
	})
	if err != nil {
		t.Fatalf("the core did not start: %v", err)
	}
	t.Cleanup(core.Close)

	payload := make([]byte, 4096)
	send := func(target string) net.Conn {
		t.Helper()
		connection, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatalf("the port did not answer: %v", err)
		}
		t.Cleanup(func() { connection.Close() })
		if err = connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatalf("no deadline: %v", err)
		}
		if _, err = io.WriteString(connection, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
			t.Fatalf("the request was not sent: %v", err)
		}
		if _, err = http.ReadResponse(bufio.NewReader(connection), nil); err != nil {
			t.Fatalf("no answer to the request: %v", err)
		}
		if _, err = connection.Write(payload); err != nil {
			t.Fatalf("nothing was sent: %v", err)
		}
		return connection
	}

	// Read once both sides have counted the echo, as the port's request head is counted in and never out.
	if _, err = io.ReadFull(send(far), make([]byte, len(payload))); err != nil {
		t.Fatalf("nothing came back past the server: %v", err)
	}
	if offered := core.Offered(); offered >= uint64(len(payload)) {
		t.Errorf("traffic past the server counted as asked of it: %d", offered)
	}
	before := core.Offered()

	send("example.com:443")
	deadline := time.Now().Add(5 * time.Second)
	for core.Offered() == before && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if core.Offered() == before {
		t.Error("a flow to the dead server was not counted")
	}
	if sent, received := core.RemoteTraffic(); sent != 0 || received != 0 {
		t.Errorf("the dead server counted %d sent, %d received", sent, received)
	}
}

func echo(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("could not open the far side: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				_, _ = io.Copy(connection, connection)
			}()
		}
	}()
	return listener.Addr().String()
}

func freePort(t testing.TB) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no free port: %v", err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

// A live change reloads the core under the same adapter, and the session's totals must not drop to zero.
func TestAReloadKeepsWhatTheSessionCarried(t *testing.T) {
	far := echo(t)
	port := freePort(t)
	document := fmt.Sprintf(`{
	  "log": {"loglevel": "none"},
	  "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": %d, "settings": {"auth": "noauth"}}],
	  "outbounds": [{"protocol": "freedom", "tag": "proxy"}],
	  "stats": {},
	  "policy": {"system": {"statsOutboundUplink": true, "statsOutboundDownlink": true}}
	}`, port)
	config := &Config{Document: []byte(document), SocksPort: port, RemoteTags: []string{"proxy"}, TunnelTags: []string{"own"}}
	instance, err := core.StartInstance("json", config.Document)
	if err != nil {
		t.Fatalf("the core did not start: %v", err)
	}
	session := &Session{instance: instance, config: config, remote: config.RemoteTags}
	t.Cleanup(session.Close)

	exchange := func() {
		t.Helper()
		connection, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatalf("the port did not answer: %v", err)
		}
		defer connection.Close()
		if err = connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatalf("no deadline: %v", err)
		}
		if _, err = io.WriteString(connection, "CONNECT "+far+" HTTP/1.1\r\nHost: "+far+"\r\n\r\n"); err != nil {
			t.Fatalf("the request was not sent: %v", err)
		}
		if _, err = http.ReadResponse(bufio.NewReader(connection), nil); err != nil {
			t.Fatalf("no answer to the request: %v", err)
		}
		if _, err = connection.Write([]byte("hello")); err != nil {
			t.Fatalf("nothing was sent: %v", err)
		}
		if _, err = io.ReadFull(connection, make([]byte, 5)); err != nil {
			t.Fatalf("nothing came back: %v", err)
		}
	}
	read := func() route.Counters {
		t.Helper()
		counters, err := session.RemoteTraffic()
		if err != nil {
			t.Fatalf("the session stopped counting: %v", err)
		}
		return counters
	}

	exchange()
	before := read()
	if before.ReceivedBytes == 0 {
		t.Fatal("the core counted nothing before the reload")
	}
	if err = session.Reload(config); err != nil {
		t.Fatalf("the reload failed: %v", err)
	}
	if after := read(); after.SentBytes < before.SentBytes || after.ReceivedBytes < before.ReceivedBytes {
		t.Errorf("the totals fell back from %+v to %+v", before, after)
	}

	exchange()
	later := read()
	if later.ReceivedBytes <= before.ReceivedBytes {
		t.Errorf("the new core's traffic was not added: %+v after %+v", later, before)
	}
	if selectors, err := session.SelectorTraffic(); err != nil || selectors != later {
		t.Errorf("the selectors carried %+v, %v, want all of %+v", selectors, err, later)
	}
}

func TestThePortsCoreStartsOnlyBetweenTwoInstallsOfTheTables(t *testing.T) {
	port := freePort(t)
	document := fmt.Sprintf(`{
	  "log": {"loglevel": "none"},
	  "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": %d}],
	  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
	}`, port)
	release := geostore.Pin()
	started := make(chan struct{})
	var running *Core
	var failure error
	go func() {
		defer close(started)
		running, failure = StartCore(&Config{Document: []byte(document), SocksPort: port, OutboundTags: []string{"direct"}})
	}()
	parktest.Wait(t, "geostore.pin(", started)
	early := false
	select {
	case <-started:
		early = true
	default:
	}
	release()
	within.Receive(t, started, "the start of the core")

	if failure != nil {
		t.Fatalf("the core did not start: %v", failure)
	}
	running.Close()
	if early {
		t.Error("the core read the tables while an install held them")
	}
}
