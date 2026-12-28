package killswitch

import (
	"errors"
	"fmt"
	"io/fs"

	"verqis-service/internal/jsonstore"
)

// Store keeps the mode across reboots: without it a booted machine blocks nothing
// until a client connects.
type Store struct {
	path string
}

func NewStore(path string) *Store { return &Store{path: path} }

// persistedMode keeps the allowed resolvers and the including list with the mode.
type persistedMode struct {
	Mode       string   `json:"mode"`
	AllowedDNS []string `json:"allowedDns,omitempty"`
	Chosen     []string `json:"chosen,omitempty"`
}

type Saved struct {
	Mode       Mode
	AllowedDNS []string
	Chosen     []string
}

// ErrUnread is a store that exists and says no mode this service knows: a torn
// or unreadable file is no proof the mode was turned off.
var ErrUnread = errors.New("the kill switch mode could not be read")

// Load answers [Off] for a store never written, and [ErrUnread] for one that
// could not be read or names no known mode.
func (s *Store) Load() (Saved, error) {
	saved, err := jsonstore.Read[persistedMode](s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return Saved{Mode: Off}, nil
	}
	if err != nil {
		return Saved{Mode: Off}, fmt.Errorf("%w: %w", ErrUnread, err)
	}
	mode, known := ModeOf(saved.Mode)
	if !known {
		return Saved{Mode: Off}, fmt.Errorf("%w: %w: mode %q", ErrUnread, jsonstore.ErrMalformed, saved.Mode)
	}
	return Saved{
		Mode:       mode,
		AllowedDNS: saved.AllowedDNS,
		Chosen:     saved.Chosen,
	}, nil
}

func (s *Store) Save(saved Saved) error {
	return jsonstore.Save(s.path, persistedMode{
		Mode:       string(saved.Mode),
		AllowedDNS: saved.AllowedDNS,
		Chosen:     saved.Chosen,
	})
}
