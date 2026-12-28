package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"verqis-service/internal/route"
)

// serverTries and serverPause cover a machine whose network is not up yet, as
// the Windows original retries a just-booted one.
const (
	serverTries = 10
	serverPause = 4 * time.Second
)

var errAbandoned = errors.New("the lookup was no longer wanted")

// resolveSession writes the first hop's server and then the peers' as
// addresses, before the engine needs them and outside the raising lock.
// Ending [ctx] calls the lookups off.
func resolveSession(ctx context.Context, config *wgConfig, entry *Entry, named []string) error {
	if entry != nil {
		if err := entry.resolve(ctx, named); err != nil {
			return fmt.Errorf("%w: the first hop", ErrServerUnresolved)
		}
	}
	if err := resolvePeers(ctx, config, named); err != nil {
		return fmt.Errorf("%w: a peer", ErrServerUnresolved)
	}
	return nil
}

func resolvePeers(ctx context.Context, config *wgConfig, named []string) error {
	for index := range config.Peers {
		endpoint := &config.Peers[index].Endpoint
		if endpoint.IsEmpty() {
			continue
		}
		address, err := serverAddress(ctx, endpoint.Host, named, resolveServer)
		if err != nil {
			return err
		}
		endpoint.Host = address
	}
	return nil
}

// serverAddress turns the server's [host] into the first address
// [route.ResolveServer] ranks.
func serverAddress(ctx context.Context, host string, named []string, lookup lookupFunc) (string, error) {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Unmap().String(), nil
	}
	var err error
	for attempt := range serverTries {
		if attempt > 0 {
			pause := time.NewTimer(serverPause)
			select {
			case <-ctx.Done():
				pause.Stop()
				return "", errAbandoned
			case <-pause.C:
			}
		}
		var found []netip.Addr
		found, err = lookup(ctx, host, named)
		if ctx.Err() != nil {
			return "", errAbandoned
		}
		if err == nil && len(found) > 0 {
			return found[0].Unmap().String(), nil
		}
	}
	if err == nil {
		err = errors.New("the host resolved to no address")
	}
	return "", err
}

type lookupFunc func(ctx context.Context, host string, named []string) ([]netip.Addr, error)

var resolveServer lookupFunc = route.ResolveServer

// answeringAddressKey is the address of the server's name that answered the
// client's probe: the start it is sent with dials it, the session keeps the name.
const answeringAddressKey = "answeringAddress"

// answeringAddressOf is the hint of [document], where it is an address.
func answeringAddressOf(document map[string]any) (string, bool) {
	address, err := netip.ParseAddr(field(document, answeringAddressKey))
	if err != nil {
		return "", false
	}
	return address.Unmap().String(), true
}

// answeringAddressIn is the hint of [raw], none where it carries no address.
func answeringAddressIn(raw []byte) netip.Addr {
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		return netip.Addr{}
	}
	address, err := netip.ParseAddr(field(document, answeringAddressKey))
	if err != nil {
		return netip.Addr{}
	}
	return address.Unmap()
}

// withoutAnsweringAddress is [raw] as the session keeps it. One without the hint
// comes back unchanged.
func withoutAnsweringAddress(raw []byte) []byte {
	var document map[string]json.RawMessage
	if json.Unmarshal(raw, &document) != nil {
		return raw
	}
	if _, found := document[answeringAddressKey]; !found {
		return raw
	}
	delete(document, answeringAddressKey)
	kept, err := json.Marshal(document)
	if err != nil {
		return raw
	}
	return kept
}
