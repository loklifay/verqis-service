package logging

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Lines is the whole log.
func Lines() []string { return LinesAfter(time.Time{}) }

func lastWords(lines []string) []string {
	words := make([]string, 0, len(lines))
	for _, line := range lines {
		words = append(words, line[strings.LastIndexByte(line, ' ')+1:])
	}
	return words
}

func TestAnExpiredLogLosesWhatIsPastItsLifetimeAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logger := ring(t)
		Printf("old")
		until := time.Now()
		time.Sleep(time.Second)
		Printf("new")

		if err := Expire(until); err != nil {
			t.Fatal(err)
		}

		if got := lastWords(Lines()); !slices.Equal(got, []string{"new"}) {
			t.Errorf("the log reads %q", got)
		}
		if got := lastWords(stored(t, logger)); !slices.Equal(got, []string{"new"}) {
			t.Errorf("the store holds %q", got)
		}
		Printf("later")
		if got := lastWords(Lines()); !slices.Equal(got, []string{"new", "later"}) {
			t.Errorf("after another line the log reads %q", got)
		}
	})
}

func TestAnExpiredFullRingKeepsItsOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ring(t)
		for range ringLines + 5 {
			Printf("old")
		}
		until := time.Now()
		time.Sleep(time.Second)
		Printf("first")
		Printf("second")

		if err := Expire(until); err != nil {
			t.Fatal(err)
		}
		Printf("third")

		if got := lastWords(Lines()); !slices.Equal(got, []string{"first", "second", "third"}) {
			t.Errorf("the log reads %q", got)
		}
		for range ringLines {
			Printf("filler")
		}
		if got := Lines(); len(got) != ringLines {
			t.Errorf("a ring filled again reads %d lines", len(got))
		}
	})
}

func TestAnExpiredLogAfterAClearShowsOnlyWhatCameLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ring(t)
		Printf("cleared")
		_ = Clear()
		Printf("old")
		until := time.Now()
		time.Sleep(time.Second)
		Printf("new")

		if err := Expire(until); err != nil {
			t.Fatal(err)
		}

		if got := lastWords(Lines()); !slices.Equal(got, []string{"new"}) {
			t.Errorf("the log reads %q", got)
		}
	})
}

func TestAnExpiredLogGivesTheSameAddressAnotherAlias(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ring(t)
		forgetAliasKey(t)
		if err := KeepAliasKey(t.TempDir()); err != nil {
			t.Fatal(err)
		}
		Printf("old")
		before := Redact("from 198.51.100.7")

		if err := Expire(time.Now()); err != nil {
			t.Fatal(err)
		}

		if after := Redact("from 198.51.100.7"); after == before {
			t.Errorf("a wiped log still links to the one after it: %q", after)
		}
	})
}

func TestAliasesAnExpiredLogCouldNotReplaceAreReplacedOnceLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ring(t)
		forgetAliasKey(t)
		directory := filepath.Join(t.TempDir(), "data")
		if err := os.Mkdir(directory, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := KeepAliasKey(directory); err != nil {
			t.Fatal(err)
		}
		Printf("old")
		before := Redact("from 198.51.100.7")
		if err := os.RemoveAll(directory); err != nil {
			t.Fatal(err)
		}
		if err := Expire(time.Now()); err == nil {
			t.Fatal("a key that could not be replaced was reported as replaced")
		}
		if err := os.Mkdir(directory, 0o755); err != nil {
			t.Fatal(err)
		}

		if err := Expire(time.Now()); err != nil {
			t.Fatal(err)
		}

		replaced := Redact("from 198.51.100.7")
		if replaced == before {
			t.Errorf("a wiped log still links to the one after it: %q", replaced)
		}
		if err := Expire(time.Now()); err != nil {
			t.Fatal(err)
		}
		if again := Redact("from 198.51.100.7"); again != replaced {
			t.Errorf("with nothing wiped the alias changed: %q, then %q", replaced, again)
		}
	})
}
