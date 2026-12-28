//go:build windows || linux

package main

import (
	"errors"
	"strings"
	"testing"

	"verqis-service/internal/killswitch"
)

func TestAReleaseSaysWhatBlocksAgainLater(t *testing.T) {
	for _, row := range []struct {
		name   string
		stored killswitch.Saved
		unread error
		wanted string
	}{
		{"strict", killswitch.Saved{Mode: killswitch.Strict}, nil, "blocks again at its next start"},
		{"soft", killswitch.Saved{Mode: killswitch.Soft}, nil, "beside the next tunnel"},
		{"off", killswitch.Saved{Mode: killswitch.Off}, nil, "blocks nothing at its next start"},
		{"unread", killswitch.Saved{Mode: killswitch.Off}, errors.New("torn"), "is unknown: torn"},
	} {
		report := releaseReport("Removed 4 filters.", row.stored, row.unread)
		for _, wanted := range []string{"Removed 4 filters.", row.wanted, "A running service"} {
			if !strings.Contains(report, wanted) {
				t.Errorf("%s: says %q, want it to mention %q", row.name, report, wanted)
			}
		}
	}
}
