package xray

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

// Closed probe cores must stop redialling their gRPC servers.
func TestAClosedCoreStopsRedialingItsGrpcServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var accepted atomic.Int32
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = connection.Close()
		}
	}()

	port := listener.Addr().(*net.TCPAddr).Port
	instance, err := core.StartInstance("json", []byte(fmt.Sprintf(`{"outbounds": [{
		"protocol": "vless",
		"settings": {"address": "127.0.0.1", "port": %d, "id": "27848739-7e62-4138-9fd3-098a63964b6b", "encryption": "none"},
		"streamSettings": {"network": "grpc", "grpcSettings": {"serviceName": "probe"}}
	}]}`, port)))
	if err != nil {
		t.Fatalf("the core: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		connection, err := core.Dial(ctx, instance, xnet.TCPDestination(xnet.ParseAddress("example.com"), 443))
		if err == nil {
			_ = connection.Close()
		}
	}()
	for deadline := time.Now().Add(3 * time.Second); accepted.Load() == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the core never dialled its gRPC server")
		}
	}

	if err := instance.Close(); err != nil {
		t.Fatalf("closing the core: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	before := accepted.Load()
	time.Sleep(3 * time.Second)
	if after := accepted.Load(); after != before {
		t.Errorf("the server was dialled %d more times after the core closed, want none", after-before)
	}
}
