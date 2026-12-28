package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"verqis-service/internal/rpc"
	"verqis-service/internal/zapret"
)

func TestTheComponentIsOnlyInstalledOrRemovedByAnElevatedCaller(t *testing.T) {
	server := rpc.NewServer()
	registerDpi(server, nil)

	for _, method := range []string{rpc.MethodDpiInstall, rpc.MethodDpiRemove} {
		client, service := net.Pipe()
		go server.Serve(service)
		_ = client.SetDeadline(time.Now().Add(5 * time.Second))

		_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"`+method+`"}`+"\n")

		line, err := bufio.NewReader(client).ReadBytes('\n')
		client.Close()
		if err != nil {
			t.Fatalf("%s: nothing came back: %v", method, err)
		}
		var response rpc.Response
		if err = json.Unmarshal(line, &response); err != nil {
			t.Fatalf("%s: unreadable answer %q: %v", method, line, err)
		}
		if response.Error == nil || response.Error.Code != rpc.CodeDpiEngine ||
			response.Error.Data == nil || response.Error.Data.Reason != "not_elevated" {
			t.Errorf("%s: error = %+v, want a refusal of the unelevated caller", method, response.Error)
		}
	}
}

func TestEveryComponentFailureHasItsWord(t *testing.T) {
	for err, want := range map[error]string{
		fmt.Errorf("%w: virus", zapret.ErrBlocked):         "blocked",
		fmt.Errorf("%w: winws2.exe", zapret.ErrDigest):     "digest_mismatch",
		fmt.Errorf("%w: answered 404", zapret.ErrDownload): "download_failed",
		zapret.ErrProbeBusy:                                "busy",
		zapret.ErrNoInterface:                              "no_interface",
		zapret.ErrNotInstalled:                             "not_installed",
		errors.New("no such host"):                         "unresolved",
	} {
		if got := dpiReason(err); got != want {
			t.Errorf("%v reads %q, want %q", err, got, want)
		}
	}
}

func TestAProbeOfTooManyCandidatesIsRefused(t *testing.T) {
	server := rpc.NewServer()
	registerDpi(server, nil)
	client, service := net.Pipe()
	go server.Serve(service)
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	candidates := make([]json.RawMessage, maxDpiCandidates+1)
	for index := range candidates {
		candidates[index] = json.RawMessage(`{}`)
	}
	params, _ := json.Marshal(rpc.DpiProbeParams{Name: "example.com", Candidates: candidates, Timeout: 1000})
	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"`+rpc.MethodDpiProbe+`","params":`+string(params)+"}\n")

	line, err := bufio.NewReader(client).ReadBytes('\n')
	if err != nil {
		t.Fatalf("nothing came back: %v", err)
	}
	var response rpc.Response
	if err = json.Unmarshal(line, &response); err != nil {
		t.Fatalf("unreadable answer %q: %v", line, err)
	}
	if response.Error == nil || response.Error.Code != rpc.ErrInvalidParams.Code {
		t.Errorf("error = %+v, want the request refused as invalid", response.Error)
	}
}

func TestAStopCallsOffTheUpgradeUnderWay(t *testing.T) {
	changes := newDpiChanges()
	installing := make(chan struct{})
	ended := make(chan error, 1)
	upgraded := make(chan struct{})
	go func() {
		defer close(upgraded)
		upgradeDpi(changes, func() bool { return true }, func(ctx context.Context) error {
			close(installing)
			<-ctx.Done()
			ended <- ctx.Err()
			return ctx.Err()
		}, []time.Duration{0, time.Hour})
	}()
	<-installing

	closed := make(chan struct{})
	go func() {
		changes.close()
		close(closed)
	}()

	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the stop waited the download out")
	}
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Errorf("the download ended with %v, want it called off", err)
	}
	select {
	case <-upgraded:
	case <-time.After(5 * time.Second):
		t.Fatal("the upgrade waited for its next try after the stop")
	}
}

func TestAWindowHearsTheEndOfEveryUpgradeTry(t *testing.T) {
	server := rpc.NewServer()
	server.Handle(rpc.MethodSubscribe, func(conn *rpc.Conn, _ json.RawMessage) (any, error) {
		return rpc.SubscribeResult{Subscription: server.Subscribe(conn, false, "")}, nil
	})
	client, service := net.Pipe()
	defer client.Close()
	go server.Serve(service)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"`+rpc.MethodSubscribe+`"}`+"\n")
	heard := bufio.NewReader(client)
	if _, err := heard.ReadBytes('\n'); err != nil {
		t.Fatal(err)
	}

	tries := 0
	install := func(context.Context) error {
		if tries++; tries == 1 {
			return zapret.ErrDownload
		}
		return nil
	}
	go upgradeDpi(newDpiChanges(), func() bool { return true }, announced(server, install), []time.Duration{0, 0})

	for try := 1; try <= 2; try++ {
		line, err := heard.ReadBytes('\n')
		if err != nil {
			t.Fatalf("nothing came after try %d: %v", try, err)
		}
		if !strings.Contains(string(line), `"`+rpc.NotifyDpi+`"`) {
			t.Errorf("try %d told %q", try, line)
		}
	}
}

func TestAStopEndsTheWaitBeforeAnUpgrade(t *testing.T) {
	changes := newDpiChanges()
	upgraded := make(chan struct{})
	tried := false
	go func() {
		defer close(upgraded)
		upgradeDpi(changes, func() bool { return true }, func(context.Context) error {
			tried = true
			return nil
		}, []time.Duration{time.Hour})
	}()

	changes.close()

	select {
	case <-upgraded:
	case <-time.After(5 * time.Second):
		t.Fatal("the upgrade waited out its delay after the stop")
	}
	if tried {
		t.Error("an upgrade was tried after the stop")
	}
}

func TestAnInstallAskedForEndsWithTheService(t *testing.T) {
	changes := newDpiChanges()
	ctx, release := changes.within(context.Background())
	defer release()

	changes.close()

	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("an install a caller asked for outlived the service")
	}
}
