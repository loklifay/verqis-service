package tunnel

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestTheLinuxClientIsKeptInTheTunnel(t *testing.T) {
	own := ownProgramsIn("/opt/verqis")
	if !slices.Equal(own, []string{"/opt/verqis/verqis_client"}) {
		t.Fatalf("own programs = %q", own)
	}

	included := AppSplit{Mode: "include", Paths: []string{"/usr/bin/bank"}}.keeping(own)
	excluded := AppSplit{Mode: "exclude", Paths: []string{"/usr/bin/bank", "/opt/verqis/verqis_client"}}.keeping(own)

	if !slices.Equal(included.Paths, []string{"/usr/bin/bank", "/opt/verqis/verqis_client"}) {
		t.Errorf("included = %q", included.Paths)
	}
	if !slices.Equal(excluded.Paths, []string{"/usr/bin/bank"}) {
		t.Errorf("excluded = %q", excluded.Paths)
	}
}

func TestLinuxPathsDifferByCase(t *testing.T) {
	if samePath("/opt/App/run", "/opt/app/run") {
		t.Error("two paths that differ by case were taken for one")
	}
	if !samePath(filepath.Join("/opt", "app"), "/opt/app") {
		t.Error("the same path was taken for two")
	}
}
