package tunnel

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"verqis-service/internal/geostore"
)

func TestTheTablesASessionNamesAreFoundAtEveryLevel(t *testing.T) {
	country, site := strings.Repeat("1a", 32), strings.Repeat("2b", 32)
	xray := `{"routing": {"rules": [{"domain": ["ext:../geo-provider/geosite-` + site + `.dat:ads"]}]}}`
	raw := `{
		"domainRules": [
			{"kind": "geoip", "value": "ir", "direction": "bypass", "table": "` + country + `"},
			{"kind": "geoip", "value": "ru", "direction": "bypass"},
			{"kind": "geoip", "value": "cu", "direction": "bypass", "table": "../geo"}
		],
		"xray_config_data": {"last_config": ` + strconv.Quote(xray) + `}
	}`

	got := providerTablesOf([]byte(raw))
	slices.SortFunc(got, func(a, b geostore.ExtraTable) int { return strings.Compare(a.Kind, b.Kind) })
	want := []geostore.ExtraTable{
		{Kind: geostore.KindGeoip, Digest: country},
		{Kind: geostore.KindGeosite, Digest: site},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("tables = %v, want %v", got, want)
	}
	if got := providerTablesOf(nil); len(got) != 0 {
		t.Fatalf("no session named %v", got)
	}
}

func TestTheListsASessionNamesAreFoundAtEveryLevel(t *testing.T) {
	first, second := strings.Repeat("1a", 32), strings.Repeat("2b", 32)
	network := `{"domainRules": [{"kind": "list", "value": "` + second + `", "direction": "bypass"}]}`
	raw := `{
		"domainRules": [
			{"kind": "list", "value": "` + first + `", "direction": "tunnel"},
			{"kind": "list", "value": "../geo", "direction": "tunnel"},
			{"kind": "zone", "value": "` + second + `", "direction": "tunnel"}
		],
		"networkServers": [{"config": ` + strconv.Quote(network) + `}]
	}`

	got := ruleListsOf([]byte(raw))
	slices.Sort(got)
	if want := []string{first, second}; !slices.Equal(got, want) {
		t.Fatalf("lists = %v, want %v", got, want)
	}
	if got := ruleListsOf(nil); len(got) != 0 {
		t.Fatalf("no session named %v", got)
	}
}

func TestTheTablesOfARememberedSessionThatWouldNotReadAreNotGivenUp(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	country := strings.Repeat("1a", 32)
	remembered := `{"protocol": "awg", "domainRules": [{"kind": "geoip", "value": "ir", "direction": "bypass", "table": "` + country + `"}]}`
	if err := manager.lastSession.Save([]byte(remembered)); err != nil {
		t.Fatal(err)
	}
	unblock := blockPath(t, lastSessionPath(data))

	if tables, err := manager.ProviderTables(); err == nil {
		t.Fatalf("a session that would not read named %v", tables)
	}

	unblock()
	tables, err := manager.ProviderTables()
	if err != nil || !slices.Equal(tables, []geostore.ExtraTable{{Kind: geostore.KindGeoip, Digest: country}}) {
		t.Errorf("the session read again named %v, %v", tables, err)
	}
}

func TestTheTablesOfTheCurrentAndTheRememberedSessionAreBothNamedOnce(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	naming := func(digest string) []byte {
		network := `{"domainRules": [{"kind": "geoip", "value": "ir", "direction": "bypass", "table": "` + digest + `"}]}`
		return []byte(`{"protocol": "awg", "networkServers": [{"config": ` + strconv.Quote(network) + `}]}`)
	}
	current, remembered := strings.Repeat("1a", 32), strings.Repeat("2b", 32)
	for _, want := range [][]string{{current, remembered}, {remembered}} {
		manager.config = naming(want[0])
		if err := manager.lastSession.Save(naming(remembered)); err != nil {
			t.Fatal(err)
		}

		tables, err := manager.ProviderTables()
		if err != nil {
			t.Fatal(err)
		}
		var digests []string
		for _, table := range tables {
			digests = append(digests, table.Digest)
		}
		if !slices.Equal(digests, want) {
			t.Errorf("tables = %v, want %v", digests, want)
		}
	}
}
