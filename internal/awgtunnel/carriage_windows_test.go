package awgtunnel

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func TestTheEntryOperationIsAnsweredBesideTheDevice(t *testing.T) {
	moved := 0
	served := operations{EntryOperation: func() error {
		moved++
		return nil
	}}
	client, server := net.Pipe()
	defer client.Close()
	go serveUAPI(nil, server, served)

	if _, err := io.WriteString(client, EntryOperation+"\n"); err != nil {
		t.Fatal(err)
	}
	answer, err := bufio.NewReader(client).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if answer != "errno=0\n" || moved != 1 {
		t.Errorf("answered %q after %d moves", answer, moved)
	}
}

func TestAnotherOperationReachesTheDeviceWhole(t *testing.T) {
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	served := operations{EntryOperation: func() error {
		t.Error("a get was taken for a move")
		return nil
	}}
	client, server := net.Pipe()
	defer client.Close()
	go serveUAPI(dev, server, served)

	if _, err := io.WriteString(client, "get=1\n\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("the device did not answer: %v", err)
		}
		if strings.HasPrefix(line, "errno=") {
			if line != "errno=0\n" {
				t.Errorf("the device answered %q", line)
			}
			return
		}
	}
}

func TestAFailedOperationAnswersItsErrno(t *testing.T) {
	served := operations{ConfigOperation: func() error { return errors.New("the filters did not move") }}
	client, server := net.Pipe()
	defer client.Close()
	go serveUAPI(nil, server, served)

	if _, err := io.WriteString(client, ConfigOperation+"\n"); err != nil {
		t.Fatal(err)
	}
	answer, err := bufio.NewReader(client).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if answer != "errno=1\n" {
		t.Errorf("answered %q", answer)
	}
}
