package tunnel

import (
	"errors"
	"io/fs"
	"os"
	"sync"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/logging"
	"verqis-service/internal/tunnel/xray"
)

// configStore is the last session's config, kept for a network rule or for the
// return after a restart, and only while one of them could use it. [seal] and
// [unseal] keep it from other users.
type configStore struct {
	path   string
	writes jsonstore.OwedWrite
	// unseal is replaceable in tests.
	unseal func([]byte) ([]byte, error)

	// wanted is what the file is to hold, nil for no file. While a write is owed the disk differs.
	mutex  sync.Mutex
	wanted []byte
	// unsure counts the unseals in a row that failed for no fault of the file.
	unsure int
}

// errSealBroken is a file no later unseal reads either.
var errSealBroken = errors.New("the sealed file is broken")

// unsureUnseals are the unseals that may fail in a row before the file counts
// as nothing.
const unsureUnseals = 5

func newConfigStore(path string) *configStore {
	return &configStore{
		path:   path,
		writes: jsonstore.OwedWrite{What: "session: the remembered tunnel"},
		unseal: unseal,
	}
}

// Read answers nil for a missing file or one that does not unseal, and an error
// only for a failure a later read may get past. XRay outbounds of an older build
// come back in the form the core reads now.
func (s *configStore) Read() ([]byte, error) {
	s.mutex.Lock()
	if s.writes.Owed() {
		wanted := s.wanted
		s.mutex.Unlock()
		return wanted, nil
	}
	s.mutex.Unlock()

	sealed, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := s.unseal(sealed)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if err == nil {
		s.unsure = 0
		return xray.SessionWithCurrentProxies(raw), nil
	}
	if !errors.Is(err, errSealBroken) && s.unsure < unsureUnseals {
		s.unsure++
		return nil, err
	}
	logging.Printf("session: the remembered tunnel could not be read: %v", err)
	return nil, nil
}

// Load is [configStore.Read] for a caller that has no use for a retry.
func (s *configStore) Load() []byte {
	raw, err := s.Read()
	if err != nil {
		logging.Printf("session: the remembered tunnel could not be read: %v", err)
	}
	return raw
}

// Save keeps [raw], and goes on trying should the write fail.
func (s *configStore) Save(raw []byte) error {
	if len(raw) == 0 {
		return errors.New("nothing to keep")
	}
	return s.put(raw, func() error {
		sealed, err := seal(raw)
		if err != nil {
			return err
		}
		return jsonstore.WriteFile(s.path, sealed)
	})
}

// Clear removes the file and goes on trying should that fail. A missing file is not an error.
func (s *configStore) Clear() error {
	return s.put(nil, func() error {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

func (s *configStore) put(wanted []byte, write func() error) error {
	s.mutex.Lock()
	s.wanted = wanted
	s.mutex.Unlock()
	return s.writes.Put(write)
}
