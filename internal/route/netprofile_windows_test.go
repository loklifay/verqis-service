package route

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// networkListIn lays a network list under the current user's key, which a test
// may write, and takes it away afterwards.
func networkListIn(t *testing.T) string {
	t.Helper()
	base := fmt.Sprintf(`Software\VerqisTests\NetworkList%d`, time.Now().UnixNano())
	t.Cleanup(func() { deleteTree(registry.CURRENT_USER, base) })
	return base
}

func addNetwork(t *testing.T, base, guid, name string, gatewayMac []byte) {
	t.Helper()
	profile, _, err := registry.CreateKey(registry.CURRENT_USER, base+`\Profiles\`+guid, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()
	if err := profile.SetStringValue("ProfileName", name); err != nil {
		t.Fatal(err)
	}
	signature, _, err := registry.CreateKey(registry.CURRENT_USER, base+`\Signatures\Unmanaged\sig-`+guid, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer signature.Close()
	if err := signature.SetStringValue("ProfileGuid", guid); err != nil {
		t.Fatal(err)
	}
	if err := signature.SetBinaryValue("DefaultGatewayMac", gatewayMac); err != nil {
		t.Fatal(err)
	}
	if err := signature.SetStringValue("Description", name); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	key, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	key.Close()
	return true
}

func deleteTree(root registry.Key, path string) {
	key, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
	if err == nil {
		names, _ := key.ReadSubKeyNames(-1)
		key.Close()
		for _, name := range names {
			deleteTree(root, path+`\`+name)
		}
	}
	_ = registry.DeleteKey(root, path)
}

func TestTheNetworksOfOurAdaptersAreForgottenAndNoOtherIs(t *testing.T) {
	base := networkListIn(t)
	router := []byte{0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e}
	addNetwork(t, base, "{1}", "Verqis", nil)
	addNetwork(t, base, "{2}", "Verqis 5", []byte{})
	addNetwork(t, base, "{3}", "Verqis 6", make([]byte, 6))
	addNetwork(t, base, "{4}", "Verqis 2", router)
	addNetwork(t, base, "{5}", "Home", nil)
	own := func(name string) bool { return strings.HasPrefix(name, "Verqis") }

	forgotten, err := forgetNetworks(registry.CURRENT_USER, base, own, registry.DeleteKey)

	if err != nil || forgotten != 3 {
		t.Fatalf("forgetNetworks() = %d, %v; want 3", forgotten, err)
	}
	for guid, kept := range map[string]bool{"{1}": false, "{2}": false, "{3}": false, "{4}": true, "{5}": true} {
		if got := exists(base + `\Profiles\` + guid); got != kept {
			t.Errorf("profile %s kept = %v, want %v", guid, got, kept)
		}
		if got := exists(base + `\Signatures\Unmanaged\sig-` + guid); got != kept {
			t.Errorf("signature of %s kept = %v, want %v", guid, got, kept)
		}
	}
}

func TestASignatureOfAProfileThatIsGoneIsForgottenByItsOwnName(t *testing.T) {
	base := networkListIn(t)
	router := []byte{0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e}
	addNetwork(t, base, "{1}", "Verqis", nil)
	addNetwork(t, base, "{2}", "Verqis 2", router)
	addNetwork(t, base, "{3}", "Home", nil)
	addNetwork(t, base, "{4}", "Office", nil)
	for _, guid := range []string{"{1}", "{2}", "{3}"} {
		if err := registry.DeleteKey(registry.CURRENT_USER, base+`\Profiles\`+guid); err != nil {
			t.Fatal(err)
		}
	}
	own := func(name string) bool { return strings.HasPrefix(name, "Verqis") }

	forgotten, err := forgetNetworks(registry.CURRENT_USER, base, own, registry.DeleteKey)

	if err != nil || forgotten != 1 {
		t.Fatalf("forgetNetworks() = %d, %v; want 1", forgotten, err)
	}
	for guid, kept := range map[string]bool{"{1}": false, "{2}": true, "{3}": true, "{4}": true} {
		if got := exists(base + `\Signatures\Unmanaged\sig-` + guid); got != kept {
			t.Errorf("signature of %s kept = %v, want %v", guid, got, kept)
		}
	}
}

func TestAListWithoutSignaturesForgetsNothing(t *testing.T) {
	base := networkListIn(t)
	profile, _, err := registry.CreateKey(registry.CURRENT_USER, base+`\Profiles\{1}`, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	_ = profile.SetStringValue("ProfileName", "Verqis")
	profile.Close()

	forgotten, err := forgetNetworks(registry.CURRENT_USER, base, func(string) bool { return true }, registry.DeleteKey)

	if err != nil || forgotten != 0 {
		t.Errorf("forgetNetworks() = %d, %v; want nothing forgotten", forgotten, err)
	}
}

func TestAMissingListIsAnError(t *testing.T) {
	_, err := forgetNetworks(registry.CURRENT_USER, networkListIn(t), func(string) bool { return true }, registry.DeleteKey)

	if !errors.Is(err, registry.ErrNotExist) {
		t.Errorf("err = %v, want %v", err, registry.ErrNotExist)
	}
}

// refusingOnce refuses the first removal of [path] and removes the rest.
func refusingOnce(path string) func(registry.Key, string) error {
	refused := false
	return func(root registry.Key, key string) error {
		if key == path && !refused {
			refused = true
			return errors.New("access is denied")
		}
		return registry.DeleteKey(root, key)
	}
}

func TestAProfileThatStayedAfterItsSignaturesGoesOnTheNextPass(t *testing.T) {
	base := networkListIn(t)
	addNetwork(t, base, "{1}", "Verqis 3", nil)
	addNetwork(t, base, "{2}", "Home", nil)
	own := func(name string) bool { return strings.HasPrefix(name, "Verqis") }
	remove := refusingOnce(base + `\Profiles\{1}`)

	if _, err := forgetNetworks(registry.CURRENT_USER, base, own, remove); err == nil {
		t.Fatal("a refused removal was not reported")
	}
	forgotten, err := forgetNetworks(registry.CURRENT_USER, base, own, remove)

	if err != nil || forgotten != 1 || exists(base+`\Profiles\{1}`) {
		t.Errorf("the second pass forgot %d, %v; the profile stays: %v", forgotten, err, exists(base+`\Profiles\{1}`))
	}
	if !exists(base+`\Profiles\{2}`) || !exists(base+`\Signatures\Unmanaged\sig-{2}`) {
		t.Error("a network not of the tunnel went")
	}
}

func TestASignatureThatStayedKeepsItsProfileForTheNextPass(t *testing.T) {
	base := networkListIn(t)
	addNetwork(t, base, "{1}", "Verqis 3", nil)
	second, _, err := registry.CreateKey(registry.CURRENT_USER, base+`\Signatures\Managed\sig-{1}`, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	_ = second.SetStringValue("ProfileGuid", "{1}")
	second.Close()
	own := func(name string) bool { return strings.HasPrefix(name, "Verqis") }
	remove := refusingOnce(base + `\Signatures\Managed\sig-{1}`)

	if _, err := forgetNetworks(registry.CURRENT_USER, base, own, remove); err == nil {
		t.Fatal("a refused removal was not reported")
	}
	if !exists(base + `\Profiles\{1}`) {
		t.Fatal("the profile went before its signatures")
	}
	forgotten, err := forgetNetworks(registry.CURRENT_USER, base, own, remove)

	if err != nil || forgotten != 1 {
		t.Errorf("the second pass forgot %d, %v", forgotten, err)
	}
	for _, path := range []string{`\Profiles\{1}`, `\Signatures\Managed\sig-{1}`, `\Signatures\Unmanaged\sig-{1}`} {
		if exists(base + path) {
			t.Errorf("%s stays", path)
		}
	}
}

// A value that does not read leaves a network named like ours, here one behind
// a router, unrecognised, so the pass fails and keeps it for the next one.
func TestASignatureThatDoesNotReadKeepsEveryNetwork(t *testing.T) {
	for value, unreadable := range map[string]func(signature registry.Key) error{
		"ProfileGuid":       func(signature registry.Key) error { return signature.SetDWordValue("ProfileGuid", 1) },
		"DefaultGatewayMac": func(signature registry.Key) error { return signature.SetStringValue("DefaultGatewayMac", "") },
	} {
		t.Run(value, func(t *testing.T) {
			base := networkListIn(t)
			addNetwork(t, base, "{1}", "Verqis 2", []byte{0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e})
			signature, err := registry.OpenKey(registry.CURRENT_USER, base+`\Signatures\Unmanaged\sig-{1}`, registry.SET_VALUE)
			if err != nil {
				t.Fatal(err)
			}
			err = unreadable(signature)
			signature.Close()
			if err != nil {
				t.Fatal(err)
			}

			forgotten, err := forgetNetworks(registry.CURRENT_USER, base, func(string) bool { return true }, registry.DeleteKey)

			if err == nil || forgotten != 0 {
				t.Errorf("forgetNetworks() = %d, %v; want a failed pass", forgotten, err)
			}
			if !exists(base+`\Profiles\{1}`) || !exists(base+`\Signatures\Unmanaged\sig-{1}`) {
				t.Error("a network whose signature did not read went")
			}
		})
	}
}
