package xray

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"verqis-service/internal/clienttest"
)

type storedSessionCase struct {
	Name      string `json:"name"`
	Document  any    `json:"document"`
	Session   any    `json:"session"`
	Expected  any    `json:"expected"`
	Unchanged bool   `json:"unchanged"`
}

func TestAStoredSessionIsReadWithItsProxiesFlatAsOnAndroid(t *testing.T) {
	var parsed struct {
		Documents []storedSessionCase `json:"documents"`
		Sessions  []storedSessionCase `json:"sessions"`
	}
	clienttest.Cases(t, "../../../../verqis-client/android/xray/src/test/resources/xray_stored_session_cases.json", &parsed)
	if len(parsed.Documents) == 0 || len(parsed.Sessions) == 0 {
		t.Fatal("no cases in the file")
	}

	for _, testCase := range parsed.Documents {
		t.Run(testCase.Name, func(t *testing.T) {
			document, err := decode(textOf(t, testCase.Document))
			if err != nil {
				t.Fatalf("unreadable document: %v", err)
			}

			changed := currentProxies(document)

			if testCase.Unchanged {
				if changed {
					t.Errorf("changed: %s", textOf(t, document))
				}
				return
			}
			assertSameValue(t, document, testCase.Expected)
		})
	}

	for _, testCase := range parsed.Sessions {
		t.Run(testCase.Name, func(t *testing.T) {
			raw := textOf(t, testCase.Session)

			read := SessionWithCurrentProxies(raw)

			if testCase.Unchanged {
				if string(read) != string(raw) {
					t.Errorf("got  %s\nwant %s", read, raw)
				}
				return
			}
			var got any
			if err := json.Unmarshal(read, &got); err != nil {
				t.Fatal(err)
			}
			assertSameValue(t, got, testCase.Expected)
		})
	}
}

// textOf is [value] as JSON, each {"$json": inner} written as the text of inner.
func textOf(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(withTexts(t, value))
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func withTexts(t *testing.T, value any) any {
	switch typed := value.(type) {
	case map[string]any:
		if inner, ok := typed["$json"]; ok && len(typed) == 1 {
			return string(textOf(t, inner))
		}
		out := map[string]any{}
		for key, item := range typed {
			out[key] = withTexts(t, item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, item := range typed {
			out[index] = withTexts(t, item)
		}
		return out
	}
	return value
}

// plainOf reads every text holding a JSON object as that object, so documents
// inside a session compare by value.
func plainOf(value any) any {
	switch typed := value.(type) {
	case string:
		var inner map[string]any
		if json.Unmarshal([]byte(typed), &inner) == nil {
			return plainOf(inner)
		}
	case map[string]any:
		out := map[string]any{}
		for key, item := range typed {
			out[key] = plainOf(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, item := range typed {
			out[index] = plainOf(item)
		}
		return out
	}
	return value
}

func assertSameValue(t *testing.T, got, expected any) {
	t.Helper()
	var gotValue, wantValue any
	for _, pair := range []struct {
		from any
		to   *any
	}{{got, &gotValue}, {expected, &wantValue}} {
		if err := json.Unmarshal(textOf(t, pair.from), pair.to); err != nil {
			t.Fatal(err)
		}
	}
	gotValue, wantValue = plainOf(gotValue), plainOf(wantValue)
	if !reflect.DeepEqual(gotValue, wantValue) {
		gotText, _ := json.Marshal(gotValue)
		wantText, _ := json.Marshal(wantValue)
		t.Errorf("got  %s\nwant %s", gotText, wantText)
	}
}

// The cases of the client hold a network's servers beside a base, so a session that changes through its servers alone is held here.
func TestASessionThatChangesThroughTheServersOfNetworksAloneIsRewritten(t *testing.T) {
	raw := []byte(`{"protocol":"awg","networkServers":[` +
		`{"config":{"protocol":"awg"}},` +
		`{"config":{"protocol":"xray","xray_config_data":{"config":` +
		`"{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"far.example.org\",\"port\":443,\"users\":[{\"id\":\"f\"}]}]}}]}"}}}]}`)

	read := SessionWithCurrentProxies(raw)

	if string(read) == string(raw) {
		t.Fatal("a session that changed only through the servers of a network came back as it was")
	}
	if strings.Contains(string(read), "vnext") {
		t.Errorf("the server of a network stayed nested: %s", read)
	}
}
