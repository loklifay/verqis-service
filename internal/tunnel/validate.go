package tunnel

import (
	"errors"
	"fmt"

	"verqis-service/internal/tunnel/xray"
)

// ValidateXray asks the core whether it would build document, and answers the
// part it would not, or nil.
func ValidateXray(document []byte) (*xray.Rejection, error) {
	rejection, err := xray.Validate(document)
	if errors.Is(err, xray.ErrInvalidConfig) {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	return rejection, err
}
