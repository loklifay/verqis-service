package xray

import (
	"fmt"

	"verqis.local/xrayprobe/validate"
)

// Rejection is the part of a document the core would not build.
type Rejection = validate.Rejection

// Validate builds the document a session would hand the core without starting
// anything. Nil means the core takes it.
func Validate(raw []byte) (*Rejection, error) {
	document, err := decode(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: not a JSON document", ErrInvalidConfig)
	}
	encoded, err := inboundless(document)
	if err != nil {
		return nil, err
	}
	return validate.Document(encoded), nil
}
