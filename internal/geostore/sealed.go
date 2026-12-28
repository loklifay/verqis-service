package geostore

import (
	"crypto/sha256"
	"encoding/hex"
)

// Sealed is content with the SHA-256 [Seal] took of it: a file is named by that
// alone, never by a digest somebody stated.
type Sealed struct {
	content []byte
	digest  string
}

// Seal hashes [content], which must not change afterwards.
func Seal(content []byte) Sealed {
	sum := sha256.Sum256(content)
	return Sealed{content: content, digest: hex.EncodeToString(sum[:])}
}

func (s Sealed) Content() []byte { return s.content }

// Digest is lowercase hex, as a stored file's name spells it.
func (s Sealed) Digest() string { return s.digest }
