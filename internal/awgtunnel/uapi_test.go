package awgtunnel

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"verqis.local/netkit/loopbind"
)

// answerOf sends [request] and reads its frame up to the blank line.
func answerOf(t *testing.T, connection net.Conn, reader *bufio.Reader, request string) map[string]string {
	t.Helper()
	if _, err := io.WriteString(connection, request); err != nil {
		t.Fatal(err)
	}
	answer := map[string]string{}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("the answer to %q broke off: %v", request, err)
		}
		if line == "\n" {
			return answer
		}
		key, value, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		answer[key] = value
	}
}

func TestTheCountersAreWhatAGetReportsWithoutThePrefixes(t *testing.T) {
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	var config strings.Builder
	fmt.Fprintf(&config, "private_key=%s\npublic_key=%s\nendpoint=203.0.113.10:55424\n", strings.Repeat("1", 64), strings.Repeat("2", 64))
	for index := range 300 {
		fmt.Fprintf(&config, "allowed_ip=10.%d.%d.0/24\n", index/256, index%256)
	}
	if err := dev.IpcSet(config.String()); err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	go ServeUAPI(dev, server, nil)
	reader := bufio.NewReader(client)

	counted := answerOf(t, client, reader, CountersOperation+"\n")
	again := answerOf(t, client, reader, CountersOperation+"\n")
	got := answerOf(t, client, reader, "get=1\n\n")

	for _, key := range []string{"public_key", "endpoint", "last_handshake_time_sec", "last_handshake_time_nsec", "tx_bytes", "rx_bytes", "errno"} {
		if counted[key] != got[key] || again[key] != got[key] {
			t.Errorf("%s is %q and %q in the counters, %q in the get", key, counted[key], again[key], got[key])
		}
	}
	if _, listed := counted["allowed_ip"]; listed {
		t.Error("the counters list the peer's prefixes")
	}
}

func TestANewPortIsAnsweredOnTheSameConnectionAsTheCounters(t *testing.T) {
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	asked := 0
	client, server := net.Pipe()
	defer client.Close()
	go ServeUAPI(dev, server, func() error {
		asked++
		return nil
	})
	reader := bufio.NewReader(client)

	moved := answerOf(t, client, reader, PortOperation+"\n")
	counted := answerOf(t, client, reader, CountersOperation+"\n")

	if moved["errno"] != "0" || asked != 1 {
		t.Errorf("the new port answered errno %q after %d asks, want 0 after one", moved["errno"], asked)
	}
	if counted["errno"] != "0" {
		t.Errorf("the counters after it answered errno %q", counted["errno"])
	}
}

func TestANewPortIsOneTheSystemChoseAgain(t *testing.T) {
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), loopbind.New(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	if err := dev.IpcSet("private_key=" + strings.Repeat("1", 64) + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	before := listenPortOf(t, dev)

	if err := NewPort(dev); err != nil {
		t.Fatalf("no new port: %v", err)
	}

	if after := listenPortOf(t, dev); after == before || after == "0" {
		t.Errorf("the device listens on %s after %s, want another port", after, before)
	}
}

func listenPortOf(t *testing.T, dev *device.Device) string {
	t.Helper()
	configuration, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(configuration) {
		if port, found := strings.CutPrefix(strings.TrimSpace(line), "listen_port="); found {
			return port
		}
	}
	t.Fatal("the device names no listening port")
	return ""
}
