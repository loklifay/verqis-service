package netrules

import (
	"errors"
	"io/fs"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/logging"
)

// Store keeps the rules across reboots beside killswitch.json: they matter most
// before anyone signs in.
type Store struct {
	path string
}

func NewStore(path string) *Store { return &Store{path: path} }

// Read answers no rules for a store never written or one that is not a
// document, and an error only for a read that may succeed later. It drops
// transports this build does not know.
func (s *Store) Read() (Rules, error) {
	saved, err := jsonstore.Read[Rules](s.path)
	if jsonstore.Unreadable(err) {
		return Rules{}, err
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		logging.Printf("%v", err)
	}
	trusted := saved.Trusted[:0]
	for _, place := range saved.Trusted {
		if place.Known() {
			trusted = append(trusted, place)
		}
	}
	saved.Trusted = trusted
	return saved, nil
}

func (s *Store) Save(rules Rules) error { return jsonstore.Save(s.path, rules) }
