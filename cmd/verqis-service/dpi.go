package main

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"verqis-service/internal/logging"
	"verqis-service/internal/rpc"
	"verqis-service/internal/tunnel"
	"verqis-service/internal/update"
	"verqis-service/internal/zapret"
)

// The archive weighs ten megabytes, and a slow link is minutes of it.
const dpiInstallTimeout = 10 * time.Minute

// Probe bounds, since any interactive user may ask through the pipe and a search
// holds the engine's slot for its whole length.
const (
	maxDpiCandidates   = 64
	minDpiProbeTimeout = time.Second
	maxDpiProbeTimeout = 20 * time.Second
)

var dpiChanging = newDpiChanges()

// dpiChanges holds one install or removal at a time. Its lifetime ends as the
// service stops, before the run does, so a stop does not wait out a download.
type dpiChanges struct {
	sync.Mutex
	lifetime context.Context
	end      context.CancelFunc
}

func newDpiChanges() *dpiChanges {
	lifetime, end := context.WithCancel(context.Background())
	return &dpiChanges{lifetime: lifetime, end: end}
}

// within is [ctx] ending with the service as well.
func (c *dpiChanges) within(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.lifetime, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// close calls off the change under way and waits for it to let go.
func (c *dpiChanges) close() {
	c.end()
	c.Lock()
	defer c.Unlock()
}

// dpiFailure is read by the status, which must not wait on an install.
var dpiFailure struct {
	sync.Mutex
	word string
}

func noteDpiFailure(word string) {
	dpiFailure.Lock()
	defer dpiFailure.Unlock()
	dpiFailure.word = word
}

func lastDpiFailure() string {
	dpiFailure.Lock()
	defer dpiFailure.Unlock()
	return dpiFailure.word
}

// registerDpi answers the component's methods and returns the upgrade of an
// older install, for the caller to run.
func registerDpi(server *rpc.Server, controller *tunnel.Manager) (upgrade func()) {
	var (
		once   sync.Once
		store  *zapret.Store
		prober *zapret.Prober
	)
	component := func() (*zapret.Store, *zapret.Prober) {
		once.Do(func() {
			if store = controller.DpiStore(); store != nil {
				store.Client = update.HTTPClient()
				prober = zapret.NewProber(store)
			}
		})
		return store, prober
	}

	server.Handle(rpc.MethodDpiStatus, func(*rpc.Conn, json.RawMessage) (any, error) {
		store, _ := component()
		if store == nil {
			return rpc.DpiStatusResult{Component: "unsupported"}, nil
		}
		return rpc.DpiStatusResult{
			Component: string(store.Holding()),
			Version:   store.Source.Version,
			Failure:   lastDpiFailure(),
		}, nil
	})

	server.Handle(rpc.MethodDpiInstall, func(conn *rpc.Conn, _ json.RawMessage) (any, error) {
		if err := requireElevatedFor(conn, "dpi engine"); err != nil {
			return nil, rpc.DpiFailure("not_elevated")
		}
		store, _ := component()
		if store == nil {
			return nil, rpc.DpiFailure("unsupported")
		}
		if !dpiChanging.TryLock() {
			return nil, rpc.DpiFailure("busy")
		}
		defer dpiChanging.Unlock()
		ctx, release := dpiChanging.within(conn.Context())
		defer release()
		defer server.Broadcast(rpc.NotifyDpi, struct{}{})
		if err := installDpi(ctx, controller, store); err != nil {
			return nil, rpc.DpiFailure(dpiReason(err))
		}
		return struct{}{}, nil
	})

	server.Handle(rpc.MethodDpiRemove, func(conn *rpc.Conn, _ json.RawMessage) (any, error) {
		if err := requireElevatedFor(conn, "dpi engine"); err != nil {
			return nil, rpc.DpiFailure("not_elevated")
		}
		store, _ := component()
		if store == nil {
			return nil, rpc.DpiFailure("unsupported")
		}
		if !dpiChanging.TryLock() {
			return nil, rpc.DpiFailure("busy")
		}
		defer dpiChanging.Unlock()
		defer server.Broadcast(rpc.NotifyDpi, struct{}{})

		err := controller.ChangeDpi(func() error {
			if err := zapret.RemoveDriver(store.Directory); err != nil {
				logging.Printf("dpi engine: the WinDivert driver was left: %v", err)
			}
			return store.Remove()
		})
		if err != nil {
			logging.Printf("dpi engine: the component was not removed: %v", err)
			noteDpiFailure("remove_failed")
			return nil, rpc.DpiFailure("remove_failed")
		}
		noteDpiFailure("")
		logging.Printf("dpi engine: the component was removed")
		return struct{}{}, nil
	})

	// Neither the name nor the answers are logged: they show where the user was going.
	server.Handle(rpc.MethodDpiProbe, decoding(func(conn *rpc.Conn, request rpc.DpiProbeParams) (any, error) {
		if len(request.Candidates) > maxDpiCandidates {
			return nil, rpc.ErrInvalidParams
		}
		store, prober := component()
		if store == nil {
			return nil, rpc.DpiFailure("unsupported")
		}
		if store.Holding() != zapret.HoldingInstalled {
			return nil, rpc.DpiFailure("not_installed")
		}
		if controller.DpiCarrying() {
			return nil, rpc.DpiFailure("busy")
		}
		candidates := make([]zapret.Strategy, len(request.Candidates))
		for index, raw := range request.Candidates {
			if json.Unmarshal(raw, &candidates[index]) != nil {
				return nil, rpc.ErrInvalidParams
			}
		}
		timeout := min(max(time.Duration(request.Timeout)*time.Millisecond, minDpiProbeTimeout), maxDpiProbeTimeout)
		budget := zapret.Budget(len(candidates), timeout)
		if asked := time.Duration(request.Budget) * time.Millisecond; asked > 0 {
			budget = min(budget, asked)
		}
		ctx, cancel := context.WithTimeout(conn.Context(), budget)
		defer cancel()
		search := zapret.Search{Run: request.Run, FirstOnly: request.FirstOnly}
		outcomes, err := prober.Probe(ctx, search, request.Name, candidates, timeout)
		if err != nil {
			return nil, rpc.DpiFailure(dpiReason(err))
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			logging.Printf("dpi engine: the search ran out of its %s after %d of %d candidates",
				budget, len(outcomes), len(candidates))
		}
		return rpc.DpiProbeResult{Results: outcomes, Over: len(outcomes) < len(candidates)}, nil
	}))

	server.Handle(rpc.MethodDpiProbeQUIC, decoding(func(conn *rpc.Conn, request rpc.DpiProbeQUICParams) (any, error) {
		_, prober := component()
		if prober == nil {
			return nil, rpc.DpiFailure("unsupported")
		}
		if controller.DpiCarrying() {
			return nil, rpc.DpiFailure("busy")
		}
		timeout := min(max(time.Duration(request.Timeout)*time.Millisecond, minDpiProbeTimeout), maxDpiProbeTimeout)
		ctx := conn.Context()
		if budget := time.Duration(request.Budget) * time.Millisecond; budget > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, budget)
			defer cancel()
		}
		outcome, err := prober.TryQUIC(ctx, request.Run, request.Name, timeout)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return rpc.DpiProbeQUICResult{Over: true}, nil
		}
		if err != nil {
			return nil, rpc.DpiFailure(dpiReason(err))
		}
		return rpc.DpiProbeQUICResult{DpiProbeOutcome: outcome}, nil
	}))

	server.Handle(rpc.MethodDpiProbeStop, func(_ *rpc.Conn, params json.RawMessage) (any, error) {
		var request rpc.DpiProbeStopParams
		if len(params) > 0 {
			if err := json.Unmarshal(params, &request); err != nil {
				return nil, rpc.ErrInvalidParams
			}
		}
		if _, prober := component(); prober != nil {
			prober.Stop(request.Run)
		}
		return struct{}{}, nil
	})

	return func() {
		if store, _ := component(); store != nil {
			install := func(ctx context.Context) error {
				logging.Printf("dpi engine: upgrading the component to zapret2 %s", store.Source.Version)
				return installDpi(ctx, controller, store)
			}
			upgradeDpi(dpiChanging, store.Outdated, announced(server, install), dpiUpgradeDelays)
		}
	}
}

// installDpi puts the pinned release in place. The caller holds [dpiChanging].
func installDpi(ctx context.Context, controller *tunnel.Manager, store *zapret.Store) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// The run and a driver of an older version hold the files the install renames over.
	err := controller.ChangeDpi(func() error {
		if err := zapret.RemoveDriver(store.Directory); err != nil {
			logging.Printf("dpi engine: the WinDivert driver of the previous install stays: %v", err)
		}
		ctx, cancel := context.WithTimeout(ctx, dpiInstallTimeout)
		defer cancel()
		return store.Install(ctx)
	})
	if err != nil {
		logging.Printf("dpi engine: the component was not installed: %v", err)
		noteDpiFailure(dpiReason(err))
		return err
	}
	noteDpiFailure("")
	logging.Printf("dpi engine: zapret2 %s installed", store.Source.Version)
	return nil
}

// announced is [change] whose end every subscriber hears.
func announced(server *rpc.Server, change func(context.Context) error) func(context.Context) error {
	return func(ctx context.Context) error {
		defer server.Broadcast(rpc.NotifyDpi, struct{}{})
		return change(ctx)
	}
}

// The service may start before the network does, so a failed upgrade is retried a few times.
var dpiUpgradeDelays = []time.Duration{0, time.Minute, 10 * time.Minute, time.Hour}

// upgradeDpi replaces a version an older service installed with the pinned
// one: whoever installed it once asked for the component, not for a version.
func upgradeDpi(changes *dpiChanges, outdated func() bool, install func(context.Context) error, delays []time.Duration) {
	for _, delay := range delays {
		wait := time.NewTimer(delay)
		select {
		case <-wait.C:
		case <-changes.lifetime.Done():
			wait.Stop()
			return
		}
		if !outdated() {
			return
		}
		if !changes.TryLock() {
			continue
		}
		err := install(changes.lifetime)
		changes.Unlock()
		if err == nil || changes.lifetime.Err() != nil {
			return
		}
	}
}

func dpiReason(err error) string {
	switch {
	case errors.Is(err, zapret.ErrBlocked):
		return "blocked"
	case errors.Is(err, zapret.ErrDigest):
		return "digest_mismatch"
	case errors.Is(err, zapret.ErrProbeBusy), errors.Is(err, zapret.ErrRunBusy):
		return "busy"
	case errors.Is(err, zapret.ErrNoInterface):
		return "no_interface"
	case errors.Is(err, zapret.ErrNotInstalled):
		return "not_installed"
	case errors.Is(err, zapret.ErrDownload):
		return "download_failed"
	default:
		return "unresolved"
	}
}
