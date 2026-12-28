package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"verqis-service/internal/tunnel/xray"
)

var probedDocument = []byte(`{"outbounds":[{"protocol":"vless","settings":{"address":"198.51.100.7","port":443,"id":"00000000-0000-0000-0000-000000000000"}}]}`)

func TestAProbeWhoseClientLeftAsksNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	answers := ProbeXray(ctx, [][]byte{probedDocument}, time.Second, 1, "")

	if len(answers) != 1 || answers[0] != (ProbeAnswer{}) {
		t.Errorf("answers = %+v, want one entrance left unasked", answers)
	}
}

func TestAProbeWaitingForAPlaceStopsWithItsClient(t *testing.T) {
	for range cap(probeBatches) {
		probeBatches <- struct{}{}
	}
	t.Cleanup(func() {
		for range cap(probeBatches) {
			<-probeBatches
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	answered := make(chan []ProbeAnswer, 1)
	go func() { answered <- ProbeXray(ctx, [][]byte{probedDocument}, time.Second, 1, "") }()

	select {
	case answers := <-answered:
		if answers[0] != (ProbeAnswer{}) {
			t.Errorf("answer = %+v, want the entrance left unasked", answers[0])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a probe whose client left still waits for a place")
	}
}

func TestAServerIsKnockedOnAndGreetedInOneLook(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_ = connection.Close()
		}
	}()
	door := listener.Addr().String()
	_, port, _ := net.SplitHostPort(door)
	document := fmt.Appendf(nil, `{"outbounds":[{"protocol":"trojan","settings":{"address":"127.0.0.1","port":%s,"password":"secret"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"www.example.com"}}}]}`, port)

	reach, err := ReachServer(context.Background(), []string{door, door, door, door, door}, document, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if want := slices.Repeat([]string{"open"}, mostDoors); !slices.Equal(reach.Doors, want) {
		t.Errorf("doors = %v, want %v", reach.Doors, want)
	}
	if want := (xray.Greeting{Own: "cut", Other: "cut"}); reach.Greeting != want {
		t.Errorf("greeting = %+v, want %+v", reach.Greeting, want)
	}
}

func TestAnEntranceWithNothingToGreetLeavesTheGreetingOut(t *testing.T) {
	document := []byte(`{"outbounds":[{"protocol":"shadowsocks","settings":{"address":"198.51.100.7","port":443,"method":"aes-256-gcm","password":"secret"}}]}`)

	reach, err := ReachServer(context.Background(), nil, document, time.Second)

	if err != nil || reach.Doors != nil || reach.Greeting != (xray.Greeting{}) {
		t.Errorf("reach = %+v, %v, want nothing asked", reach, err)
	}
}

func TestADocumentThatIsNoneIsRefusedAsAConfig(t *testing.T) {
	if _, err := ReachServer(context.Background(), nil, []byte("outbounds"), time.Second); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("error = %v, want an invalid config", err)
	}
}
