// Package geoiptest writes country tables for tests, with the core's own types.
package geoiptest

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

// Table is [Write] for [countries], prefixes by code.
func Table(t *testing.T, countries map[string][]string) string {
	t.Helper()

	list := &geodata.GeoIPList{}
	for code, prefixes := range countries {
		entry := &geodata.GeoIP{Code: code}
		for _, text := range prefixes {
			prefix := netip.MustParsePrefix(text)
			entry.Cidr = append(entry.Cidr, &geodata.CIDR{
				Ip:     prefix.Addr().AsSlice(),
				Prefix: uint32(prefix.Bits()),
			})
		}
		list.Entry = append(list.Entry, entry)
	}
	return Write(t, list)
}

// Write answers the path of [list] in a temporary directory of its own.
func Write(t *testing.T, list *geodata.GeoIPList) string {
	t.Helper()

	data, err := proto.Marshal(list)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	path := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}
