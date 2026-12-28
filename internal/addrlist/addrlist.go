// Package addrlist reads addresses out of user-written lists, dropping entries
// that cannot be read rather than refusing the list.
package addrlist

import (
	"net/netip"
	"strings"
)

// Parse reads one address per entry, ignoring a prefix length and unmapping
// IPv4-mapped IPv6 addresses.
func Parse(values []string) []netip.Addr {
	parsed := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		if address, ok := One(value); ok {
			parsed = append(parsed, address)
		}
	}
	return parsed
}

// Split is Parse of one comma-separated line.
func Split(value string) []netip.Addr {
	return Parse(strings.Split(value, ","))
}

// One is a single entry as an address, and false for anything that is not one.
func One(value string) (netip.Addr, bool) {
	if index := strings.IndexByte(value, '/'); index >= 0 {
		value = value[:index]
	}
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, false
	}
	return address.Unmap(), true
}
