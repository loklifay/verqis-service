package logging

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	aliasKeyFile   = "log-alias.key"
	aliasKeyLength = 32
	// aliasKeyRecheck bounds how stale the tunnel process's key may be, at one stat per interval.
	aliasKeyRecheck = time.Second
)

var errAliasKeyLength = errors.New("the log alias key has the wrong length")

// The key never leaves the service: the pipe is open to every interactive user,
// and one who chose the key and then started a tunnel of their own, becoming
// the log's reader, could test any address in the lines before.
var aliasKey struct {
	sync.Mutex
	path    string
	value   []byte
	checked time.Time
}

// KeepAliasKey reads the key from the data directory, which only SYSTEM and
// administrators may open, minting it on the first start. Both processes that
// write the ring call it, so an address has one alias in either's lines.
func KeepAliasKey(directory string) error {
	path := filepath.Join(directory, aliasKeyFile)
	value, err := readAliasKey(path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errAliasKeyLength) {
		value, err = mintAliasKey(path)
	}
	if err != nil {
		return err
	}
	aliasKey.Lock()
	defer aliasKey.Unlock()
	aliasKey.path, aliasKey.value = path, value
	aliasKey.checked = time.Now()
	return nil
}

// rotateAliasKey goes with every clear, so a log kept from before cannot be
// matched to one after.
func rotateAliasKey() error {
	aliasKey.Lock()
	path := aliasKey.path
	aliasKey.Unlock()
	if path == "" {
		return nil
	}
	value, err := mintAliasKey(path)
	if err != nil {
		return err
	}
	aliasKey.Lock()
	defer aliasKey.Unlock()
	aliasKey.value, aliasKey.checked = value, time.Now()
	return nil
}

// currentAliasKey follows a rotation made by the other process by the key
// itself: neither the file's time nor its identity tells a rotation within one
// clock tick. A failed reread keeps the key in hand.
func currentAliasKey() []byte {
	aliasKey.Lock()
	defer aliasKey.Unlock()
	if aliasKey.path == "" || time.Since(aliasKey.checked) < aliasKeyRecheck {
		return aliasKey.value
	}
	aliasKey.checked = time.Now()
	if value, err := readAliasKey(aliasKey.path); err == nil && !bytes.Equal(value, aliasKey.value) {
		aliasKey.value = value
	}
	return aliasKey.value
}

func readAliasKey(path string) ([]byte, error) {
	value, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(value) != aliasKeyLength {
		return nil, errAliasKeyLength
	}
	return value, nil
}

// mintAliasKey replaces the file whole, so the other process never reads half
// a key.
func mintAliasKey(path string) ([]byte, error) {
	value := make([]byte, aliasKeyLength)
	if _, err := rand.Read(value); err != nil {
		return nil, err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), aliasKeyFile+".*")
	if err != nil {
		return nil, err
	}
	_, writeErr := temporary.Write(value)
	closeErr := temporary.Close()
	if err = errors.Join(writeErr, closeErr); err == nil {
		err = os.Rename(temporary.Name(), path)
	}
	if err != nil {
		_ = os.Remove(temporary.Name())
		return nil, err
	}
	return value, nil
}
