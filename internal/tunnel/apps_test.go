package tunnel

import (
	"strings"
	"testing"
)

func withApps(mode string, apps string) string {
	return strings.Replace(
		awgClientJSON(),
		`"config_version": 0,`,
		`"config_version": 0,
		 "appSplitTunnelType": `+mode+`,
		 "splitTunnelApps": [`+apps+`],`,
		1,
	)
}

func TestAppSplitIsOffWithoutTheKeys(t *testing.T) {
	split := AppSplitFrom([]byte(awgClientJSON()))

	if split.Wanted() {
		t.Fatalf("a config without the keys asked for split tunneling: %+v", split)
	}
	if split.Mode != "off" {
		t.Errorf("mode = %q, want off", split.Mode)
	}
}

func TestAppSplitReadsBothModes(t *testing.T) {
	for _, entry := range []struct{ value, want string }{
		{"1", "include"},
		{"2", "exclude"},
	} {
		split := AppSplitFrom([]byte(withApps(entry.value, `"C:\\a\\one.exe"`)))
		if split.Mode != entry.want {
			t.Errorf("appSplitTunnelType %s = %q, want %q", entry.value, split.Mode, entry.want)
		}
		if !split.Wanted() {
			t.Errorf("appSplitTunnelType %s did not ask for anything", entry.value)
		}
	}
}

func TestAppSplitModeZeroWinsOverTheList(t *testing.T) {
	split := AppSplitFrom([]byte(withApps("0", `"C:\\a\\one.exe"`)))

	if split.Wanted() || split.Mode != "off" {
		t.Fatalf("mode zero still asked for something: %+v", split)
	}
}

func TestAppSplitAnEmptyListIsOff(t *testing.T) {
	split := AppSplitFrom([]byte(withApps("2", "")))

	if split.Wanted() {
		t.Fatalf("an empty list asked for something: %+v", split)
	}
}

func TestAppSplitKeepsThePathsAndDropsBlanks(t *testing.T) {
	split := AppSplitFrom([]byte(withApps("2", `"C:\\a\\one.exe", "  ", "D:\\b\\two.exe"`)))

	want := []string{`C:\a\one.exe`, `D:\b\two.exe`}
	if len(split.Paths) != len(want) {
		t.Fatalf("paths = %v, want %v", split.Paths, want)
	}
	for i := range want {
		if split.Paths[i] != want[i] {
			t.Errorf("path %d = %q, want %q", i, split.Paths[i], want[i])
		}
	}
}

func TestAppSplitSurvivesRubbish(t *testing.T) {
	for _, document := range []string{"", "not json", "[]", `{"splitTunnelApps": "one.exe"}`} {
		if split := AppSplitFrom([]byte(document)); split.Wanted() {
			t.Errorf("%q asked for something: %+v", document, split)
		}
	}
}

func TestReconnectOnNetworkChangeDefaultsToYes(t *testing.T) {
	cases := map[string]bool{
		`{}`:                                    true,
		`{"reconnectOnNetworkChange": true}`:    true,
		`{"reconnectOnNetworkChange": "true"}`:  true,
		`{"reconnectOnNetworkChange": false}`:   false,
		`{"reconnectOnNetworkChange": "false"}`: false,
		`not json`:                              true,
	}
	for document, wanted := range cases {
		if got := ReconnectOnNetworkChange([]byte(document)); got != wanted {
			t.Errorf("%s → %v, want %v", document, got, wanted)
		}
	}
}

func TestWaitingForNetworkIsAskedForExplicitly(t *testing.T) {
	cases := map[string]bool{
		`{}`:                        false,
		`{"waitForNetwork": true}`:  true,
		`{"waitForNetwork": false}`: false,
		`not json`:                  false,
	}
	for document, wanted := range cases {
		if got := termsOf([]byte(document)).waitsForNetwork; got != wanted {
			t.Errorf("%s → %v, want %v", document, got, wanted)
		}
	}
}
