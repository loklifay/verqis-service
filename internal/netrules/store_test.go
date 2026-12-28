package netrules

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func store(t *testing.T) *Store {
	t.Helper()
	return NewStore(filepath.Join(t.TempDir(), "nested", "networks.json"))
}

func read(t *testing.T, saved *Store) Rules {
	t.Helper()
	rules, err := saved.Read()
	if err != nil {
		t.Fatalf("the rules could not be read: %v", err)
	}
	return rules
}

func TestTheRulesSurviveBeingWrittenDown(t *testing.T) {
	saved := store(t)
	if err := saved.Save(Rules{Trusted: places(home, airport), Connect: true}); err != nil {
		t.Fatalf("could not write: %v", err)
	}

	// A fresh Store over the same path stands for the next run of the service.
	rules := read(t, NewStore(saved.path))
	if len(rules.Trusted) != 2 || rules.Trusted[0].Fingerprint != home || rules.Trusted[1].Fingerprint != airport {
		t.Errorf("trusted = %v, want both networks", rules.Trusted)
	}
	if !rules.Connect {
		t.Error("automatic connection was not remembered")
	}
}

func TestNothingWrittenDownIsNoRules(t *testing.T) {
	if rules := read(t, store(t)); !rules.Empty() || rules.Connect {
		t.Errorf("rules = %v, want none", rules)
	}
}

func TestAnUnreadableStoreIsNoRules(t *testing.T) {
	saved := store(t)
	if err := saved.Save(Rules{Trusted: places(home)}); err != nil {
		t.Fatalf("could not write: %v", err)
	}
	if err := os.WriteFile(saved.path, []byte(`{"trusted":[{"transp`), 0o600); err != nil {
		t.Fatalf("could not truncate: %v", err)
	}

	if rules := read(t, saved); !rules.Empty() {
		t.Errorf("rules = %v, want none", rules)
	}
}

func TestAStoreThatWouldNotReadIsNoProofOfNoRules(t *testing.T) {
	saved := store(t)
	if err := os.MkdirAll(saved.path, 0o755); err != nil {
		t.Fatalf("could not stand a directory in the way: %v", err)
	}

	if _, err := saved.Read(); err == nil {
		t.Error("a store that would not read answered no rules")
	}
}

func TestATransportNobodyKnowsIsDropped(t *testing.T) {
	saved := store(t)
	if err := os.MkdirAll(filepath.Dir(saved.path), 0o755); err != nil {
		t.Fatalf("could not make the directory: %v", err)
	}
	const document = `{"trusted":[{"transport":"starlink"},` +
		`{"transport":"wifi","subnet":"192.168.1.0/24","gateway":"10.0.0.1"}],"connect":true}`
	if err := os.WriteFile(saved.path, []byte(document), 0o600); err != nil {
		t.Fatalf("could not write: %v", err)
	}

	rules := read(t, saved)
	if len(rules.Trusted) != 1 || rules.Trusted[0].Fingerprint != home {
		t.Errorf("trusted = %v, want the one network this build understands", rules.Trusted)
	}
	if !rules.Connect {
		t.Error("the rest of the document was thrown away with the entry")
	}
}

func TestForgettingEveryNetworkIsRemembered(t *testing.T) {
	saved := store(t)
	if err := saved.Save(Rules{Trusted: places(home), Connect: true}); err != nil {
		t.Fatalf("could not write: %v", err)
	}
	if err := saved.Save(Rules{}); err != nil {
		t.Fatalf("could not write: %v", err)
	}

	if rules := read(t, saved); !rules.Empty() || rules.Connect {
		t.Errorf("rules = %v, want none", rules)
	}
}

func TestAStoreWithoutARouterAndOneWithItBothRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	document := `{"trusted":[
		{"transport":"wifi","subnet":"192.168.1.0/24","gateway":"10.0.0.1"},
		{"transport":"wifi","subnet":"192.168.1.0/24","gateway":"10.0.0.1","gatewayMac":"a4:2b:b0:11:22:33"}
	]}`
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	read, err := NewStore(path).Read()
	if err != nil {
		t.Fatal(err)
	}
	want := []Place{{Fingerprint: home}, {Fingerprint: home, GatewayMAC: "a4:2b:b0:11:22:33"}}
	if !slices.Equal(read.Trusted, want) {
		t.Errorf("trusted = %+v, want %+v", read.Trusted, want)
	}
}
