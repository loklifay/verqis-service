package route

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows"
)

// DnsFlushResolverCache is undocumented but exported by every supported Windows.
var procDnsFlushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// FlushResolverCache empties the DNS Client cache, whose answers never reach the
// name observer.
func FlushResolverCache() error {
	if err := procDnsFlushResolverCache.Find(); err != nil {
		return err
	}
	if flushed, _, err := procDnsFlushResolverCache.Call(); flushed == 0 {
		return fmt.Errorf("DnsFlushResolverCache: %w", err)
	}
	return nil
}

// WaitForDNS waits for a resolver on the adapter. The tunnel service sets them last, on a goroutine of its own.
func (a *Adapter) WaitForDNS(timeout time.Duration) error {
	carries := func() bool {
		servers, err := a.luid.DNS()
		return err == nil && len(servers) > 0
	}
	if waitFor(carries, timeout, nil) {
		return nil
	}
	return fmt.Errorf("no resolver on %s", a.name)
}
