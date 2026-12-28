package main

import (
	"context"
	"errors"
	"strings"
	"sync"

	"verqis-service/internal/geostore"
	"verqis-service/internal/rpc"
)

// uploadsHeldCeiling bounds what every client together may have the service
// hold in memory at once: a pair of whole tables and room beside them.
const uploadsHeldCeiling = 3 * rpc.MaxUploadBytes

var (
	errUploadTooLarge = errors.New("the upload is past the ceiling")
	errUploadUnknown  = errors.New("no such upload on this connection")
	errUploadOrder    = errors.New("a piece out of order or past the declared size")
	errUploadDigest   = errors.New("the bytes do not match their digest")
)

// uploads holds what clients hand over in pieces. Each upload belongs to the
// connection that began it and is dropped when that connection ends, so a
// client gone midway leaves nothing behind.
type uploads struct {
	mutex sync.Mutex
	next  int64
	held  map[int64]*upload
	// reserved is the declared size of every upload held, counted from its beginning.
	reserved int64
}

type upload struct {
	owner     context.Context
	size      int64
	data      []byte
	committed bool
	// sealed is [data] once committed, when no piece is taken any more.
	sealed geostore.Sealed
}

// begin reserves [size] bytes for an upload [owner] will send. An empty one
// is a table cut to no set, which only the pair takes.
func (u *uploads) begin(owner context.Context, size int64) (int64, error) {
	if size < 0 {
		return 0, errUploadOrder
	}
	if size > rpc.MaxUploadBytes {
		return 0, errUploadTooLarge
	}
	u.mutex.Lock()
	defer u.mutex.Unlock()
	if u.reserved+size > uploadsHeldCeiling {
		return 0, errUploadTooLarge
	}
	if u.held == nil {
		u.held = map[int64]*upload{}
	}
	u.next++
	id := u.next
	u.held[id] = &upload{owner: owner, size: size, data: make([]byte, 0, size)}
	u.reserved += size
	context.AfterFunc(owner, func() { u.drop(id) })
	return id, nil
}

// chunk appends the piece that starts at [offset], which must be where the
// last one ended.
func (u *uploads) chunk(owner context.Context, id, offset int64, piece []byte) error {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	held, err := u.ownedLocked(owner, id)
	if err != nil {
		return err
	}
	if held.committed || offset != int64(len(held.data)) || offset+int64(len(piece)) > held.size {
		return errUploadOrder
	}
	held.data = append(held.data, piece...)
	return nil
}

// commit closes an upload whose bytes are all there and hash to [digest].
func (u *uploads) commit(owner context.Context, id int64, digest string) error {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	held, err := u.ownedLocked(owner, id)
	if err != nil {
		return err
	}
	if int64(len(held.data)) != held.size {
		return errUploadOrder
	}
	sealed := geostore.Seal(held.data)
	if !strings.EqualFold(sealed.Digest(), digest) {
		u.dropLocked(id)
		return errUploadDigest
	}
	held.committed, held.sealed = true, sealed
	return nil
}

// claim hands over committed uploads, all of them or none, and
// forgets them. Their reservation stays until release, which may be called
// more than once.
func (u *uploads) claim(owner context.Context, ids ...int64) (tables []geostore.Sealed, release func(), err error) {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	var size int64
	for at, id := range ids {
		held, err := u.ownedLocked(owner, id)
		if err != nil {
			return nil, nil, err
		}
		if !held.committed {
			return nil, nil, errUploadOrder
		}
		for _, earlier := range ids[:at] {
			if earlier == id {
				return nil, nil, errUploadUnknown
			}
		}
		tables = append(tables, held.sealed)
		size += held.size
	}
	for _, id := range ids {
		delete(u.held, id)
	}
	var once sync.Once
	return tables, func() {
		once.Do(func() {
			u.mutex.Lock()
			defer u.mutex.Unlock()
			u.reserved -= size
		})
	}, nil
}

func (u *uploads) ownedLocked(owner context.Context, id int64) (*upload, error) {
	held, ok := u.held[id]
	if !ok || held.owner != owner {
		return nil, errUploadUnknown
	}
	return held, nil
}

func (u *uploads) drop(id int64) {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	u.dropLocked(id)
}

func (u *uploads) dropLocked(id int64) {
	if held, ok := u.held[id]; ok {
		u.reserved -= held.size
		delete(u.held, id)
	}
}

// uploadFailure is the answer a refused upload step gives the client.
func uploadFailure(err error) error {
	if errors.Is(err, errUploadTooLarge) || errors.Is(err, errUploadDigest) {
		return rpc.ErrGeoTables
	}
	return rpc.ErrInvalidParams
}
