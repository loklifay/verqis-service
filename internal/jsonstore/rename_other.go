//go:build !windows

package jsonstore

import "os"

func rename(from, to string) error { return os.Rename(from, to) }
