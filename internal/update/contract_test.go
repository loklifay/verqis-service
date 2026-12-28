package update

import (
	"crypto/ed25519"
	"encoding/base64"
	"regexp"
	"slices"
	"testing"
	"verqis-service/internal/clienttest"
)

// The files are the client's. Without its checkout beside this repository the
// checks are skipped.
const (
	signedReleasePath = "../../../verqis-client/test/data/update/signed_release.json"
	clientKeyPath     = "../../../verqis-client/lib/data/update/update_key.dart"
)

func TestTheServiceTakesWhatTheClientSigned(t *testing.T) {
	var signed struct {
		PublicKey string `json:"publicKey"`
		Manifest  string `json:"manifest"`
		Signature string `json:"signature"`
	}
	clienttest.Cases(t, signedReleasePath, &signed)
	key, err := base64.StdEncoding.DecodeString(signed.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	release, err := Verify([]ed25519.PublicKey{key}, []byte(signed.Manifest), signed.Signature)
	if err != nil {
		t.Fatalf("the service refused what the client signed: %v", err)
	}
	if release.Version != "2026.9.28+1" {
		t.Errorf("version %q", release.Version)
	}
	if _, err := release.AssetFor("windows-x64"); err != nil {
		t.Errorf("the Windows asset: %v", err)
	}
}

func TestTheServiceTrustsTheKeysTheClientPins(t *testing.T) {
	list := regexp.MustCompile(`(?s)const List<String> updatePublicKeys = \[(.*?)\];`).
		FindSubmatch(clienttest.Read(t, clientKeyPath))
	if list == nil {
		t.Fatal("no updatePublicKeys in the client")
	}
	var client []string
	for _, match := range regexp.MustCompile(`'([^']*)'`).FindAllSubmatch(list[1], -1) {
		client = append(client, string(match[1]))
	}
	if !slices.Equal(client, PublicKeys) {
		t.Errorf("client %q, service %q", client, PublicKeys)
	}
}
