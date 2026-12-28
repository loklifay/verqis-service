package geoip

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/xtls/xray-core/common/geodata"

	"verqis-service/internal/geoip/geoiptest"
)

// only reads every table from [path].
func only(path string) Paths { return func(string) string { return path } }

func TestPrefixesSplitByWhereTheRuleSendsThem(t *testing.T) {
	path := geoiptest.Table(t, map[string][]string{
		"ru": {"5.8.0.0/16", "2a00:1148::/32"},
		"cn": {"1.2.4.0/24"},
		"ir": {"2.144.0.0/12"},
	})

	sets, err := Prefixes(only(path), []Country{
		{Code: "ru", Direction: PastTunnel},
		{Code: "cn"},
		{Code: "ir", Direction: Refused},
	})
	if err != nil {
		t.Fatalf("prefixes: %v", err)
	}

	if len(sets.Bypass) != 2 {
		t.Fatalf("bypass = %v, want the two ranges of ru", sets.Bypass)
	}
	if len(sets.Tunnel) != 1 || sets.Tunnel[0].String() != "1.2.4.0/24" {
		t.Fatalf("tunnel = %v, want the one range of cn", sets.Tunnel)
	}
	if len(sets.Refused) != 1 || sets.Refused[0].String() != "2.144.0.0/12" {
		t.Fatalf("refused = %v, want the one range of ir", sets.Refused)
	}
}

func TestACountryOutsideTheTableContributesNothing(t *testing.T) {
	path := geoiptest.Table(t, map[string][]string{"ru": {"5.8.0.0/16"}})

	sets, err := Prefixes(only(path), []Country{{Code: "jp", Direction: PastTunnel}})
	if err != nil {
		t.Fatalf("prefixes: %v", err)
	}
	if !sets.Empty() {
		t.Fatalf("got %v, want nothing", sets)
	}
}

func TestATableThatCannotBeReadIsAnError(t *testing.T) {
	if _, err := Prefixes(only("/nowhere/geoip.dat"), []Country{{Code: "ru"}}); err == nil {
		t.Fatal("a missing table was accepted")
	}

	path := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(path, []byte("not a protobuf at all"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := Prefixes(only(path), []Country{{Code: "ru"}}); err == nil {
		t.Fatal("a damaged table was accepted")
	}
}

func TestNoCountriesReadNoTable(t *testing.T) {
	sets, err := Prefixes(only("/nowhere/geoip.dat"), nil)
	if err != nil {
		t.Fatalf("prefixes: %v", err)
	}
	if !sets.Empty() {
		t.Fatal("a policy with no country rule read something")
	}
}

func TestReverseMatchIsRefused(t *testing.T) {
	list := &geodata.GeoIPList{Entry: []*geodata.GeoIP{{
		Code:         "ru",
		ReverseMatch: true,
	}}}
	path := geoiptest.Write(t, list)

	if _, err := Prefixes(only(path), []Country{{Code: "ru", Direction: PastTunnel}}); err == nil {
		t.Fatal("a reverse-matching entry was accepted")
	}
}

func TestADamagedRangeIsDroppedRatherThanTheTable(t *testing.T) {
	list := &geodata.GeoIPList{Entry: []*geodata.GeoIP{{
		Code: "ru",
		Cidr: []*geodata.CIDR{
			{Ip: netip.MustParseAddr("5.8.0.0").AsSlice(), Prefix: 40},
			{Ip: []byte{1, 2}, Prefix: 8},
			{Ip: netip.MustParseAddr("5.9.0.0").AsSlice(), Prefix: 16},
		},
	}}}
	path := geoiptest.Write(t, list)

	sets, err := Prefixes(only(path), []Country{{Code: "ru"}})
	if err != nil {
		t.Fatalf("prefixes: %v", err)
	}
	if len(sets.Tunnel) != 1 || sets.Tunnel[0].String() != "5.9.0.0/16" {
		t.Fatalf("tunnel = %v, want the one range that was whole", sets.Tunnel)
	}
}

func TestTheCountryOfAnAddressIsOneOfThoseAskedAbout(t *testing.T) {
	path := geoiptest.Table(t, map[string][]string{
		"ru": {"5.8.0.0/16"},
		"cn": {"1.2.4.0/24"},
	})
	wanted := []Country{{Code: "ru", Direction: PastTunnel}}

	country, found, err := CountryOf(only(path), wanted, netip.MustParseAddr("5.8.1.1"))
	if err != nil || !found || country != wanted[0] {
		t.Fatalf("5.8.1.1 = %+v (found %v, err %v), want ru", country, found, err)
	}
	if _, found, _ := CountryOf(only(path), wanted, netip.MustParseAddr("1.2.4.5")); found {
		t.Error("a country nobody asked about was answered")
	}
}

// A provider's table may carry a code the device's carries too, and each country
// is read from the table its rule named.
func TestEachCountryIsReadFromItsOwnTable(t *testing.T) {
	paths := map[string]string{
		"":         geoiptest.Table(t, map[string][]string{"ru": {"5.8.0.0/16"}}),
		"provider": geoiptest.Table(t, map[string][]string{"ru": {"77.88.0.0/16"}, "ir": {"2.144.0.0/12"}}),
	}
	wanted := []Country{
		{Code: "ru", Direction: PastTunnel},
		{Table: "provider", Code: "ru", Direction: Refused},
		{Table: "provider", Code: "ir"},
	}

	sets, err := Prefixes(func(name string) string { return paths[name] }, wanted)
	if err != nil {
		t.Fatalf("prefixes: %v", err)
	}
	want := Sets{
		Tunnel:  []netip.Prefix{netip.MustParsePrefix("2.144.0.0/12")},
		Bypass:  []netip.Prefix{netip.MustParsePrefix("5.8.0.0/16")},
		Refused: []netip.Prefix{netip.MustParsePrefix("77.88.0.0/16")},
	}
	if !reflect.DeepEqual(sets, want) {
		t.Fatalf("sets = %+v, want %+v", sets, want)
	}

	country, found, err := CountryOf(func(name string) string { return paths[name] },
		wanted, netip.MustParseAddr("77.88.1.1"))
	if err != nil || !found || country.Table != "provider" || country.Direction != Refused {
		t.Fatalf("country = %+v, %v, %v; want the provider's ru", country, found, err)
	}
}

func TestATableWithNoFileIsAnError(t *testing.T) {
	path := geoiptest.Table(t, map[string][]string{"ru": {"5.8.0.0/16"}})
	paths := func(name string) string {
		if name == "" {
			return path
		}
		return ""
	}
	if _, err := Prefixes(paths, []Country{{Code: "ru"}, {Table: "provider", Code: "ir"}}); err == nil {
		t.Fatal("a country of a table with no file was taken")
	}
}
