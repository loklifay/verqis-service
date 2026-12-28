package xray

import (
	"encoding/json"
	"reflect"
	"testing"
)

func assertSameDocument(t *testing.T, document map[string]any, expected json.RawMessage) {
	t.Helper()
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err = json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(expected, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %s\nwant %s", encoded, expected)
	}
}
