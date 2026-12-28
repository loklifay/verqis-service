// Package geoip turns the XRay core's geoip.dat into prefixes, which the
// desktop tunnel, raised with `Table = off`, lays as routes. The format is read
// by [geotable], which the Android router shares.
package geoip

import (
	"fmt"
	"net/netip"
	"os"
	"strings"

	"verqis.local/netkit/geotable"
)

type Direction uint8

const (
	IntoTunnel Direction = iota
	PastTunnel
	Refused
)

type Country struct {
	// The digest of a subscription provider's table, or empty for the device's own.
	Table     string
	Code      string
	Direction Direction
}

type Paths func(table string) string

// key is a country within its own table: two tables may carry one code.
type key struct{ table, code string }

func keyOf(country Country) key {
	return key{country.Table, strings.ToLower(country.Code)}
}

// Sets is the ranges of the wanted countries, in the pile the rule that named
// each country asked for.
type Sets struct {
	Tunnel  []netip.Prefix
	Bypass  []netip.Prefix
	Refused []netip.Prefix
}

// Empty answers whether any country contributed a range at all.
func (s Sets) Empty() bool {
	return len(s.Tunnel) == 0 && len(s.Bypass) == 0 && len(s.Refused) == 0
}

// Prefixes returns the ranges of [wanted] from their tables by direction. A code
// missing from a trimmed table matches nothing. An unreadable file is an error.
func Prefixes(paths Paths, wanted []Country) (Sets, error) {
	if len(wanted) == 0 {
		return Sets{}, nil
	}
	table, err := Read(paths, wanted)
	if err != nil {
		return Sets{}, err
	}
	return table.Sets(wanted), nil
}

// Table is the ranges of the wanted countries, held for repeated questions.
type Table struct {
	wanted    []Country
	countries map[key][]netip.Prefix
}

// Read decodes the countries [wanted] names, each from its own table, the first
// naming of a code in a table deciding where it goes. A file that cannot be read
// is an error.
func Read(paths Paths, wanted []Country) (*Table, error) {
	table := &Table{countries: map[key][]netip.Prefix{}}
	asked := map[string]map[string]bool{}
	var order []string
	for _, country := range wanted {
		name := keyOf(country)
		codes, seen := asked[name.table]
		if !seen {
			codes = map[string]bool{}
			asked[name.table] = codes
			order = append(order, name.table)
		}
		if !codes[name.code] {
			codes[name.code] = true
			table.wanted = append(table.wanted, country)
		}
	}
	for _, name := range order {
		data, err := os.ReadFile(paths(name))
		if err != nil {
			return nil, fmt.Errorf("read the geoip table: %w", err)
		}
		countries, err := geotable.Countries(data, asked[name])
		if err != nil {
			return nil, fmt.Errorf("the geoip table is not readable: %w", err)
		}
		for code, prefixes := range countries {
			table.countries[key{name, code}] = prefixes
		}
	}
	return table, nil
}

// CountryOf answers which of [wanted] [address] belongs to, reading the tables per
// question rather than keeping codes beside every session's prefixes.
func CountryOf(paths Paths, wanted []Country, address netip.Addr) (Country, bool, error) {
	if len(wanted) == 0 {
		return Country{}, false, nil
	}
	table, err := Read(paths, wanted)
	if err != nil {
		return Country{}, false, err
	}
	country, found := table.CountryOf(address)
	return country, found, nil
}

// Sets is [Prefixes] over a table already read: each of [wanted] must have been
// asked of [Read], and the first naming of a code decides where it goes.
func (t *Table) Sets(wanted []Country) Sets {
	var sets Sets
	named := make(map[key]bool, len(wanted))
	for _, country := range wanted {
		name := keyOf(country)
		if named[name] {
			continue
		}
		named[name] = true
		prefixes := t.countries[name]
		switch country.Direction {
		case PastTunnel:
			sets.Bypass = append(sets.Bypass, prefixes...)
		case Refused:
			sets.Refused = append(sets.Refused, prefixes...)
		default:
			sets.Tunnel = append(sets.Tunnel, prefixes...)
		}
	}
	return sets
}

// PrefixesOf is the ranges of one country [Read] was asked for, nil for any other.
func (t *Table) PrefixesOf(country Country) []netip.Prefix {
	return t.countries[keyOf(country)]
}

// CountryOf is [CountryOf] over a table already in memory.
func (t *Table) CountryOf(address netip.Addr) (Country, bool) {
	address = address.Unmap()
	for _, country := range t.wanted {
		for _, prefix := range t.countries[keyOf(country)] {
			if prefix.Contains(address) {
				return country, true
			}
		}
	}
	return Country{}, false
}
