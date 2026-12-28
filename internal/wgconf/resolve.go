package wgconf

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// resolveTries and resolvePause cover a resolver that is not up yet, as the
// Windows original retries a just-booted machine.
const (
	resolveTries = 10
	resolvePause = 4 * time.Second
)

var (
	errNoAddress = errors.New("the host resolved to no address")
)

// resolveHostname prefers IPv4, as the original does, and retries only what the
// resolver calls temporary. The service writes the server's address before a
// config gets here, so this only covers a name that got through anyway.
func resolveHostname(name string) (string, error) {
	if address, err := netip.ParseAddr(name); err == nil {
		return address.String(), nil
	}
	var err error
	for attempt := range resolveTries {
		if attempt > 0 {
			time.Sleep(resolvePause)
		}
		var resolved string
		resolved, err = resolveHostnameOnce(name)
		if err == nil {
			return resolved, nil
		}
		var lookup *net.DNSError
		if !errors.As(err, &lookup) || !lookup.Temporary() {
			return "", err
		}
	}
	return "", err
}

func resolveHostnameOnce(name string) (string, error) {
	context, cancel := context.WithTimeout(context.Background(), resolvePause)
	defer cancel()
	found, err := net.DefaultResolver.LookupNetIP(context, "ip", name)
	if err != nil {
		return "", err
	}
	v6 := ""
	for _, address := range found {
		address = address.Unmap()
		if address.Is4() {
			return address.String(), nil
		}
		if v6 == "" {
			v6 = address.String()
		}
	}
	if v6 != "" {
		return v6, nil
	}
	return "", errNoAddress
}
