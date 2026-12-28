//go:build !windows

package sparsefile

import "os"

// markSparse has nothing to do where a write past the end leaves a hole by itself.
func markSparse(*os.File) error { return nil }
