package tunnel

import (
	"encoding/json"
	"fmt"
)

// Linux has no machine-scoped DPAPI: the file is root's alone, in a directory
// nobody else may enter, and is kept as it is.
func seal(raw []byte) ([]byte, error) { return raw, nil }

// unseal refuses a file a power cut left torn.
func unseal(stored []byte) ([]byte, error) {
	if !json.Valid(stored) {
		return nil, fmt.Errorf("%w: not a whole document", errSealBroken)
	}
	return stored, nil
}
