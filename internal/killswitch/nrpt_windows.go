package killswitch

import (
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/sys/windows/registry"

	"verqis-service/internal/logging"
)

// The product's one rule in the Name Resolution Policy Table, under a fixed key
// so a later run finds what an earlier one left.
const (
	nrptRule            = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{6f3b2c1e-8d4a-4f7e-9b05-3c2a1d7e9f40}`
	nrptGroupPolicy     = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`
	nrptOverrideServers = 0x8
)

// pointNamesAt sends every name to [resolvers] through the NRPT. Without it the stub, told
// «no such name» on the tunnel, asks every other adapter's resolver, which the guard blocks,
// and waits twelve seconds per missing name. A policy-owned table ignores local rules.
func pointNamesAt(resolvers []netip.Addr) error {
	if policyOwnsNRPT() {
		logging.Printf("dns guard: group policy owns the name resolution table, a missing name waits out the other adapters")
		return nil
	}
	servers := nrptServers(resolvers)
	if servers == "" {
		return forgetNamesRule()
	}
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptRule, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return errors.Join(
		key.SetDWordValue("Version", 1),
		key.SetStringsValue("Name", []string{"."}),
		key.SetStringValue("GenericDNSServers", servers),
		key.SetDWordValue("ConfigOptions", nrptOverrideServers),
	)
}

// forgetNamesRule takes the rule out. The stub notices the key at once.
func forgetNamesRule() error {
	err := registry.DeleteKey(registry.LOCAL_MACHINE, nrptRule)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

func policyOwnsNRPT() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptGroupPolicy, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false
	}
	defer key.Close()
	names, _ := key.ReadSubKeyNames(1)
	return len(names) > 0
}

// nrptServers is the rule's server list: each address once, in order.
func nrptServers(resolvers []netip.Addr) string {
	seen := make(map[netip.Addr]bool, len(resolvers))
	servers := make([]string, 0, len(resolvers))
	for _, resolver := range resolvers {
		resolver = resolver.Unmap()
		if !resolver.IsValid() || seen[resolver] {
			continue
		}
		seen[resolver] = true
		servers = append(servers, resolver.String())
	}
	return strings.Join(servers, ";")
}
