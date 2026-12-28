package tunnel

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"go4.org/netipx"
	"verqis-service/internal/jsondoc"
)

// The three values the client writes, the same ones the Android side reads.
const (
	splitDisabled = 0
	splitInclude  = 1
	splitExclude  = 2
)

// allowedIPsFor turns the split half of the config into the peer's AllowedIPs:
// include is the list, exclude its exact complement.
func allowedIPsFor(document map[string]any, data map[string]any, routing NameRouting) (string, error) {
	prefixes, err := peerPrefixesFor(document, data, routing)
	if err != nil {
		return "", err
	}
	parts := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		parts = append(parts, prefix.String())
	}
	return strings.Join(parts, ", "), nil
}

// peerPrefixesFor is what the peer accepts: the split list, widened where our
// routes reach further, since a route the peer does not accept drops packets
// silently. Programs an including list binds to the tunnel go anywhere.
func peerPrefixesFor(
	document map[string]any, data map[string]any, routing NameRouting,
) ([]netip.Prefix, error) {
	if routing.AppInclude || (routing.OwnsRoutes() && routing.AnsweredInto()) {
		return declaredPrefixes(data)
	}
	prefixes, err := allowedPrefixesFor(document, data)
	if err != nil || !routing.OwnsRoutes() {
		return prefixes, err
	}
	var accepted netipx.IPSetBuilder
	for _, prefix := range prefixes {
		accepted.AddPrefix(prefix)
	}
	set, err := accepted.IPSet()
	if err != nil {
		return nil, err
	}
	for _, kept := range routing.keptInTunnel() {
		if !set.ContainsPrefix(kept) {
			prefixes = append(prefixes, kept)
		}
	}
	return prefixes, nil
}

// allowedPrefixesFor is the same set as prefixes, for AllowedIPs and for our
// own routes under `Table = off`. Without a split it falls back on the declared
// AllowedIPs, which have no default.
func allowedPrefixesFor(document map[string]any, data map[string]any) ([]netip.Prefix, error) {
	mode := splitMode(document)
	sites := splitSitesOf(document)
	if mode == splitDisabled || len(sites) == 0 {
		return declaredPrefixes(data)
	}

	var builder netipx.IPSetBuilder
	if mode == splitExclude {
		// Everything is what this config declares, so an IPv4-only config keeps IPv6 outside.
		declared, err := declaredPrefixes(data)
		if err != nil {
			return nil, err
		}
		for _, prefix := range declared {
			builder.AddPrefix(prefix)
		}
		for _, prefix := range sites {
			builder.RemovePrefix(prefix)
		}
	} else {
		for _, prefix := range sites {
			builder.AddPrefix(prefix)
		}
	}

	set, err := builder.IPSet()
	if err != nil {
		return declaredPrefixes(data)
	}
	prefixes := set.Prefixes()
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("%w: the excluded sites cover every address the config routes", ErrInvalidConfig)
	}
	return prefixes, nil
}

func declaredPrefixes(data map[string]any) ([]netip.Prefix, error) {
	line, err := allowedIPs(data)
	if err != nil {
		return nil, err
	}
	return parsePrefixes(line), nil
}

func parsePrefixes(line string) []netip.Prefix {
	parts := strings.Split(line, ",")
	prefixes := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		if prefix, ok := parsePrefix(strings.TrimSpace(part)); ok {
			prefixes = append(prefixes, prefix)
		}
	}
	return prefixes
}

func splitMode(document map[string]any) int {
	return splitModeOf(document, "splitTunnelType")
}

// splitModeOf reads one of the three modes. Numbers arrive as text, as every
// document is decoded with UseNumber.
func splitModeOf(document map[string]any, key string) int {
	switch field(document, key) {
	case "1":
		return splitInclude
	case "2":
		return splitExclude
	}
	return splitDisabled
}

// parsePrefix reads what the screen accepts for an address: a subnet in CIDR
// form, or one address, which is the subnet of itself.
func parsePrefix(text string) (netip.Prefix, bool) {
	if prefix, err := netip.ParsePrefix(text); err == nil {
		return prefix.Masked(), true
	}
	if address, err := netip.ParseAddr(text); err == nil {
		return netip.PrefixFrom(address.Unmap(), address.Unmap().BitLen()), true
	}
	return netip.Prefix{}, false
}

// hasPrefix answers whether [prefixList] would return anything, without
// building and sorting a list that may run to tens of thousands.
func hasPrefix(value any) bool {
	list, _ := value.([]any)
	for _, item := range list {
		if _, ok := parsePrefix(strings.TrimSpace(jsondoc.Text(item))); ok {
			return true
		}
	}
	return false
}

// prefixList drops what is not a prefix: one bad row must not stop the tunnel.
func prefixList(value any) []netip.Prefix {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	prefixes := make([]netip.Prefix, 0, len(list))
	for _, item := range list {
		text := strings.TrimSpace(jsondoc.Text(item))
		if text == "" {
			continue
		}
		if prefix, ok := parsePrefix(text); ok {
			prefixes = append(prefixes, prefix)
		}
	}
	return sortedPrefixes(prefixes)
}

func sortedPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	slices.SortFunc(prefixes, func(one, other netip.Prefix) int {
		if order := one.Addr().Compare(other.Addr()); order != 0 {
			return order
		}
		return one.Bits() - other.Bits()
	})
	return prefixes
}
