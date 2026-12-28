package route

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// networkList is where the Network List Service keeps every network it has seen.
const networkList = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList`

// ForgetOwnNetworks removes the networks seen without a gateway that Windows registered for this
// product's adapters, which [own] names, and answers how many went. A profile goes only after all its
// signatures did, a signature without a profile by its own name. A value that does not read fails the pass.
func ForgetOwnNetworks(own func(name string) bool) (int, error) {
	return forgetNetworks(registry.LOCAL_MACHINE, networkList, own, registry.DeleteKey)
}

func forgetNetworks(
	root registry.Key, base string, own func(string) bool,
	remove func(root registry.Key, path string) error,
) (int, error) {
	signatures, listed, err := signaturesByProfile(root, base)
	if err != nil {
		return 0, err
	}
	profiles, err := registry.OpenKey(root, base+`\Profiles`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return 0, err
	}
	guids, err := profiles.ReadSubKeyNames(-1)
	profiles.Close()
	if err != nil {
		return 0, err
	}

	forgotten := 0
	var failures []error
	for _, guid := range guids {
		path := base + `\Profiles\` + guid
		name, err := stringValue(root, path, "ProfileName")
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			failures = append(failures, fmt.Errorf("reading %s: %w", path, err))
		}
		if err != nil || !own(name) {
			continue
		}
		seen := signatures[guid]
		if len(seen) == 0 && !listed || !allGatewayless(seen) {
			continue
		}
		stayed := false
		for _, signature := range seen {
			if err := remove(root, signature.path); err != nil {
				failures = append(failures, err)
				stayed = true
			}
		}
		if stayed {
			continue
		}
		if err := remove(root, path); err != nil {
			failures = append(failures, err)
			continue
		}
		forgotten++
	}
	for guid, seen := range signatures {
		if slices.ContainsFunc(guids, func(listed string) bool { return strings.EqualFold(listed, guid) }) {
			continue
		}
		for _, signature := range seen {
			if !own(signature.name) || !allGatewayless([]networkSignature{signature}) {
				continue
			}
			if err := remove(root, signature.path); err != nil {
				failures = append(failures, err)
				continue
			}
			forgotten++
		}
	}
	return forgotten, errors.Join(failures...)
}

type networkSignature struct {
	path string
	// name is the network's as Windows first saw it, empty where it did not say.
	name       string
	gatewayMac []byte
}

// signaturesByProfile reads how each profile was recognised, managed and not,
// and whether there is a list of signatures at all.
func signaturesByProfile(root registry.Key, base string) (found map[string][]networkSignature, listed bool, err error) {
	found = map[string][]networkSignature{}
	for _, kind := range []string{"Unmanaged", "Managed"} {
		parent := base + `\Signatures\` + kind
		key, err := registry.OpenKey(root, parent, registry.ENUMERATE_SUB_KEYS)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		listed = true
		names, err := key.ReadSubKeyNames(-1)
		key.Close()
		if err != nil {
			return nil, false, err
		}
		for _, name := range names {
			path := parent + `\` + name
			guid, signature, err := readSignature(root, path)
			if errors.Is(err, registry.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, false, fmt.Errorf("reading %s: %w", path, err)
			}
			found[guid] = append(found[guid], signature)
		}
	}
	return found, listed, nil
}

func allGatewayless(signatures []networkSignature) bool {
	for _, signature := range signatures {
		for _, octet := range signature.gatewayMac {
			if octet != 0 {
				return false
			}
		}
	}
	return true
}

func stringValue(root registry.Key, path, name string) (string, error) {
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer key.Close()
	value, _, err := key.GetStringValue(name)
	return value, err
}

// readSignature answers [registry.ErrNotExist] for a signature of no profile.
// One without a gateway MAC is a network seen without a gateway.
func readSignature(root registry.Key, path string) (guid string, signature networkSignature, err error) {
	signature.path = path
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return "", signature, err
	}
	defer key.Close()
	guid, _, err = key.GetStringValue("ProfileGuid")
	if err != nil {
		return "", signature, err
	}
	signature.name, _, err = key.GetStringValue("Description")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return "", signature, err
	}
	signature.gatewayMac, _, err = key.GetBinaryValue("DefaultGatewayMac")
	if errors.Is(err, registry.ErrNotExist) {
		return guid, signature, nil
	}
	return guid, signature, err
}
