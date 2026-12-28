// Package update installs a release signed by the release key. It never runs a file
// a caller named: the pipe is open to every user of the machine.
package update

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

var (
	// ErrNoKey is a build without a release key, which installs nothing.
	ErrNoKey = errors.New("no release key in this build")

	ErrUnsigned = errors.New("the manifest is not signed by the release key")
	ErrNotNewer = errors.New("the release is not newer than the installed one")
	ErrNoAsset  = errors.New("the release has nothing for this machine")
)

// maxAssetSize bounds a download even from a signed manifest.
const maxAssetSize = 512 << 20

// Manifest is what a release says about itself. Its `signed` is the client's to
// read: the service installs only a version newer than its own, which an older
// manifest cannot turn into a downgrade.
type Manifest struct {
	Version string           `json:"version"`
	Assets  map[string]Asset `json:"assets"`
}

// Asset is one file of a release, keyed in [Manifest.Assets] by platform:
// `windows-x64`, `windows-arm64`, `android-arm64-v8a`.
type Asset struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Verify reads [manifest] only after [signature], base64 Ed25519 over its
// exact bytes, checks against one of [keys].
func Verify(keys []ed25519.PublicKey, manifest []byte, signature string) (*Manifest, error) {
	keys = slices.DeleteFunc(slices.Clone(keys), func(key ed25519.PublicKey) bool {
		return len(key) != ed25519.PublicKeySize
	})
	if len(keys) == 0 {
		return nil, ErrNoKey
	}
	signed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signature))
	if err != nil || !slices.ContainsFunc(keys, func(key ed25519.PublicKey) bool {
		return ed25519.Verify(key, manifest, signed)
	}) {
		return nil, ErrUnsigned
	}
	var parsed Manifest
	if err := json.Unmarshal(manifest, &parsed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsigned, err)
	}
	if _, ok := ParseVersion(parsed.Version); !ok {
		return nil, fmt.Errorf("%w: version %q", ErrUnsigned, parsed.Version)
	}
	return &parsed, nil
}

// AssetFor is the file of [platform], refused when its description would let
// the download go anywhere but an HTTPS address or grow without bound.
func (m *Manifest) AssetFor(platform string) (Asset, error) {
	asset, ok := m.Assets[platform]
	if !ok {
		return Asset{}, ErrNoAsset
	}
	address, err := url.Parse(asset.URL)
	if err != nil || address.Scheme != "https" || address.Host == "" {
		return Asset{}, fmt.Errorf("%w: %s is not an https address", ErrNoAsset, platform)
	}
	if digest, err := hex.DecodeString(asset.SHA256); err != nil || len(digest) != 32 {
		return Asset{}, fmt.Errorf("%w: %s has no sha256", ErrNoAsset, platform)
	}
	if asset.Size <= 0 || asset.Size > maxAssetSize {
		return Asset{}, fmt.Errorf("%w: %s weighs %d bytes", ErrNoAsset, platform, asset.Size)
	}
	if asset.Name == "" || strings.ContainsAny(asset.Name, `/\:`) {
		return Asset{}, fmt.Errorf("%w: %s has no plain file name", ErrNoAsset, platform)
	}
	return asset, nil
}

// Version is a calendar version with a build number: `2026.9.27+1` is {2026, 9,
// 27, 1}.
type Version [4]int

func ParseVersion(text string) (Version, bool) {
	main, build, hasBuild := strings.Cut(strings.TrimSpace(text), "+")
	parts := strings.Split(main, ".")
	if len(parts) != 3 {
		return Version{}, false
	}
	if !hasBuild {
		build = "0"
	}
	var version Version
	for index, part := range append(parts, build) {
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 {
			return Version{}, false
		}
		version[index] = number
	}
	return version, true
}

// Newer keeps an older signed release from being replayed as a downgrade.
func (v Version) Newer(than Version) bool {
	for index := range v {
		if v[index] != than[index] {
			return v[index] > than[index]
		}
	}
	return false
}

func (v Version) String() string {
	return fmt.Sprintf("%d.%d.%d+%d", v[0], v[1], v[2], v[3])
}
