package crashes

import "time"

// ProgramCrash is one Application Error or Application Hang event of a program
// of this product.
type ProgramCrash struct {
	At time.Time

	// Kind is `crash` or `hang`. Program and Module are file names, Exception and
	// Offset the event's hex words, empty for a hang.
	Kind      string
	Program   string
	Version   string
	Module    string
	Exception string
	Offset    string
}
