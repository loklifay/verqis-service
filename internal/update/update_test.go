package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var installerBytes = []byte("MZ this is not a real installer")

func signedRelease(t *testing.T, version, url string) (ed25519.PublicKey, []byte, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(installerBytes)
	manifest, err := json.Marshal(Manifest{
		Version: version,
		Assets: map[string]Asset{
			"windows-x64": {
				Name:   "VerqisSetup-x64.exe",
				URL:    url,
				SHA256: hex.EncodeToString(digest[:]),
				Size:   int64(len(installerBytes)),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return public, manifest, base64.StdEncoding.EncodeToString(ed25519.Sign(private, manifest))
}

func TestOnlyTheReleaseKeyIsBelieved(t *testing.T) {
	key, manifest, signature := signedRelease(t, "2026.9.28+1", "https://example.org/x.exe")
	keys := []ed25519.PublicKey{key}
	if _, err := Verify(keys, manifest, signature); err != nil {
		t.Fatalf("a signed manifest was refused: %v", err)
	}

	tampered := append([]byte(nil), manifest...)
	tampered[len(tampered)-2] ^= 1
	if _, err := Verify(keys, tampered, signature); !errors.Is(err, ErrUnsigned) {
		t.Errorf("an edited manifest was believed: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := Verify([]ed25519.PublicKey{other}, manifest, signature); !errors.Is(err, ErrUnsigned) {
		t.Errorf("another key's word was taken: %v", err)
	}
	if _, err := Verify([]ed25519.PublicKey{other, key}, manifest, signature); err != nil {
		t.Errorf("the second key of the list was not believed: %v", err)
	}
	if _, err := Verify(nil, manifest, signature); !errors.Is(err, ErrNoKey) {
		t.Errorf("a build without a key checked something: %v", err)
	}
}

func TestOnlyALaterReleaseIsNewer(t *testing.T) {
	current, _ := ParseVersion("2026.9.27+2")
	for text, newer := range map[string]bool{
		"2026.9.27+3":  true,
		"2026.9.28":    true,
		"2026.10.1+1":  true,
		"2026.9.27+2":  false,
		"2026.9.27+1":  false,
		"2025.12.31+9": false,
	} {
		version, ok := ParseVersion(text)
		if !ok {
			t.Fatalf("%s did not parse", text)
		}
		if version.Newer(current) != newer {
			t.Errorf("%s newer than %s: want %v", text, current, newer)
		}
	}
	for _, junk := range []string{"", "2026.9", "2026.9.x+1", "2026.9.27+-1"} {
		if _, ok := ParseVersion(junk); ok {
			t.Errorf("%q parsed", junk)
		}
	}
}

func TestAnAssetThatCouldGoAnywhereIsRefused(t *testing.T) {
	good := Asset{Name: "a.exe", URL: "https://example.org/a.exe", SHA256: hex.EncodeToString(make([]byte, 32)), Size: 10}
	for name, asset := range map[string]Asset{
		"plain http":  {Name: good.Name, URL: "http://example.org/a.exe", SHA256: good.SHA256, Size: good.Size},
		"no digest":   {Name: good.Name, URL: good.URL, SHA256: "abc", Size: good.Size},
		"no size":     {Name: good.Name, URL: good.URL, SHA256: good.SHA256},
		"a path":      {Name: `..\a.exe`, URL: good.URL, SHA256: good.SHA256, Size: good.Size},
		"without end": {Name: good.Name, URL: good.URL, SHA256: good.SHA256, Size: maxAssetSize + 1},
	} {
		release := Manifest{Assets: map[string]Asset{"windows-x64": asset}}
		if _, err := release.AssetFor("windows-x64"); !errors.Is(err, ErrNoAsset) {
			t.Errorf("%s was taken: %v", name, err)
		}
	}
	release := Manifest{Assets: map[string]Asset{"windows-x64": good}}
	if _, err := release.AssetFor("windows-arm64"); !errors.Is(err, ErrNoAsset) {
		t.Errorf("another machine's installer was offered: %v", err)
	}
}

func installer(t *testing.T, key ed25519.PublicKey, server *httptest.Server, installed string) (*Installer, *[]string) {
	t.Helper()
	launched := []string{}
	current, _ := ParseVersion(installed)
	return &Installer{
		Keys:      []ed25519.PublicKey{key},
		Directory: filepath.Join(t.TempDir(), "update"),
		Platform:  "windows-x64",
		Installed: func() (Version, error) { return current, nil },
		Client:    server.Client(),
		Launch: func(path string) (<-chan error, error) {
			launched = append(launched, path)
			return make(chan error), nil
		},
	}, &launched
}

func TestAnInstallDownloadsChecksAndLeavesAMarker(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(installerBytes)
	}))
	defer server.Close()
	key, manifest, signature := signedRelease(t, "2026.9.28+1", server.URL+"/VerqisSetup-x64.exe")
	install, launched := installer(t, key, server, "2026.9.27+1")

	started, err := install.Install(context.Background(), manifest, signature, Caller{Session: 3, User: "S-1-5-21-1"})
	if err != nil {
		t.Fatal(err)
	}
	if started.Version.String() != "2026.9.28+1" || len(*launched) != 1 {
		t.Fatalf("version %s, launched %v", started.Version, *launched)
	}
	if content, _ := os.ReadFile((*launched)[0]); string(content) != string(installerBytes) {
		t.Error("what was launched is not what was downloaded")
	}

	relaunch, ok, err := ReadMarker(install.Directory)
	if err != nil || !ok || relaunch.Session != 3 || relaunch.User != "S-1-5-21-1" || relaunch.Version != "2026.9.28+1" {
		t.Errorf("marker: %+v %v %v", relaunch, ok, err)
	}
}

func TestAMarkerLeftByAnInstallLongAgoRaisesNothing(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, markerName)
	if err := os.WriteFile(path, []byte(`{"session":3,"version":"2026.9.28+1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * markerLifetime)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}

	if _, ok, _ := ReadMarker(directory); ok {
		t.Error("a marker of an install that died days ago raised a window")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("the stale marker was left to be read again")
	}
}

func TestAMarkerThatIsNoneIsTakenAway(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, markerName)
	if err := os.WriteFile(path, []byte(`{"session":3,`), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, ok, err := ReadMarker(directory); ok || err != nil {
		t.Errorf("a cut-off marker answered %v with %v", ok, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("the cut-off marker was left to be read again")
	}
}

func freshMarker(t *testing.T) (string, Relaunch) {
	t.Helper()
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, markerName), []byte(`{"session":3,"user":"S-1","version":"2026.9.28+1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	relaunch, ok, err := ReadMarker(directory)
	if err != nil || !ok {
		t.Fatalf("a fresh marker was not read: %v", err)
	}
	return directory, relaunch
}

func TestAMarkerWaitsForTheInstallerThatMayStillTakeThisServiceAway(t *testing.T) {
	directory, relaunch := freshMarker(t)
	var given time.Time

	if AwaitInstaller(directory, func(until time.Time) bool {
		given = until
		return false
	}) {
		t.Error("a marker went ahead of an installer still running")
	}
	if given.Before(relaunch.Expires.Add(-time.Second)) || given.After(relaunch.Expires.Add(time.Second)) {
		t.Errorf("the installer was waited for until %v, want the marker's expiry %v", given, relaunch.Expires)
	}
	if _, ok, _ := ReadMarker(directory); !ok {
		t.Error("the marker was lost while its installer still ran")
	}
	if !AwaitInstaller(directory, func(time.Time) bool { return true }) {
		t.Error("a marker was held back once its installer had ended")
	}
}

func TestNoMarkerWaitsForNoInstaller(t *testing.T) {
	if AwaitInstaller(t.TempDir(), func(time.Time) bool {
		t.Error("an installer was waited for with no window to raise")
		return true
	}) {
		t.Error("a window was owed with no marker")
	}
}

func TestAWindowThatDidNotStartIsRaisedOnTheNextTry(t *testing.T) {
	directory, relaunch := freshMarker(t)
	tries := 0

	err := RaiseOwed(directory, relaunch, time.Millisecond, func(Relaunch) (bool, error) {
		tries++
		if tries == 1 {
			return false, errors.New("the user's session is still being set up")
		}
		return true, nil
	})

	if err != nil || tries != 2 {
		t.Errorf("ended with %v after %d tries, want one window on the second", err, tries)
	}
	if _, ok, _ := ReadMarker(directory); ok {
		t.Error("the marker outlived the window it promised")
	}
}

func TestAMarkerThatExpiresWhileTryingIsLetGo(t *testing.T) {
	directory, relaunch := freshMarker(t)
	relaunch.Expires = time.Now().Add(5 * time.Millisecond)
	tries := 0

	err := RaiseOwed(directory, relaunch, time.Millisecond, func(Relaunch) (bool, error) {
		tries++
		return false, errors.New("no user in session 3")
	})

	if err == nil || tries == 0 {
		t.Errorf("ended with %v after %d tries", err, tries)
	}
	if _, ok, _ := ReadMarker(directory); ok {
		t.Error("an expired marker was left to be read again")
	}
}

func TestASessionAnotherUserTookIsNotTriedAgain(t *testing.T) {
	directory, relaunch := freshMarker(t)
	tries := 0

	err := RaiseOwed(directory, relaunch, time.Millisecond, func(Relaunch) (bool, error) {
		tries++
		return false, ErrOtherUser
	})

	if !errors.Is(err, ErrOtherUser) || tries != 1 {
		t.Errorf("ended with %v after %d tries", err, tries)
	}
	if _, ok, _ := ReadMarker(directory); ok {
		t.Error("the marker stayed for a session someone else has")
	}
}

func TestAMarkerALaterInstallWroteOutlivesTheEarlierRetry(t *testing.T) {
	directory, relaunch := freshMarker(t)
	relaunch.Expires = time.Now().Add(50 * time.Millisecond)
	later := marker{Session: 4, User: "S-1", Version: "2026.9.29+1", Attempt: "later"}
	tries := 0

	err := RaiseOwed(directory, relaunch, time.Millisecond, func(Relaunch) (bool, error) {
		tries++
		if tries == 1 {
			if err := writeMarker(directory, later); err != nil {
				t.Fatal(err)
			}
		}
		return false, errors.New("no user in session 3")
	})

	if !errors.Is(err, ErrMarkerTaken) || tries != 1 {
		t.Errorf("ended with %v after %d tries, want to stop at the later marker", err, tries)
	}
	if read, ok, _ := ReadMarker(directory); !ok || read.Version != later.Version || read.Session != later.Session {
		t.Errorf("marker: %+v %v, want the later install's", read, ok)
	}
}

func TestAFileOtherThanTheNamedOneIsNeverLaunched(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(append(installerBytes, '!'))
	}))
	defer server.Close()
	key, manifest, signature := signedRelease(t, "2026.9.28+1", server.URL+"/VerqisSetup-x64.exe")
	install, launched := installer(t, key, server, "2026.9.27+1")

	if _, err := install.Install(context.Background(), manifest, signature, Caller{Session: 1}); !errors.Is(err, ErrDigest) {
		t.Fatalf("a longer file passed: %v", err)
	}
	if len(*launched) != 0 {
		t.Error("it was launched anyway")
	}
}

// breakingAt serves the installer but drops a connection that starts before
// [cut] there, and notes the ranges it was asked for.
func breakingAt(t *testing.T, cut int) (*httptest.Server, *[]string) {
	t.Helper()
	pauses := downloadPauses
	downloadPauses = []time.Duration{0, 0}
	t.Cleanup(func() { downloadPauses = pauses })
	ranges := []string{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		asked := request.Header.Get("Range")
		ranges = append(ranges, asked)
		from := 0
		writer.Header().Set("Content-Length", strconv.Itoa(len(installerBytes)))
		if _, err := fmt.Sscanf(asked, "bytes=%d-", &from); err == nil {
			writer.Header().Set("Content-Length", strconv.Itoa(len(installerBytes)-from))
			writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, len(installerBytes)-1, len(installerBytes)))
			writer.WriteHeader(http.StatusPartialContent)
		}
		if from >= cut {
			_, _ = writer.Write(installerBytes[from:])
			return
		}
		_, _ = writer.Write(installerBytes[from:cut])
		_ = http.NewResponseController(writer).Flush()
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(server.Close)
	return server, &ranges
}

func TestALostDownloadGoesOnFromWhereItBroke(t *testing.T) {
	server, ranges := breakingAt(t, 10)
	key, manifest, signature := signedRelease(t, "2026.9.28+1", server.URL+"/VerqisSetup-x64.exe")
	install, launched := installer(t, key, server, "2026.9.27+1")

	if _, err := install.Install(context.Background(), manifest, signature, Caller{Session: 1}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"", "bytes=10-"}; !slices.Equal(*ranges, want) {
		t.Errorf("asked for %q, want %q", *ranges, want)
	}
	if content, err := os.ReadFile((*launched)[0]); err != nil || !bytes.Equal(content, installerBytes) {
		t.Errorf("launched %q %v", content, err)
	}
}

func TestAConnectionGoneSilentIsTakenForLost(t *testing.T) {
	silence, pauses := downloadSilence, downloadPauses
	downloadSilence, downloadPauses = 200*time.Millisecond, []time.Duration{0}
	t.Cleanup(func() { downloadSilence, downloadPauses = silence, pauses })
	var asked atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if asked.Add(1) > 1 {
			_, _ = writer.Write(installerBytes)
			return
		}
		writer.Header().Set("Content-Length", strconv.Itoa(len(installerBytes)))
		_, _ = writer.Write(installerBytes[:10])
		_ = http.NewResponseController(writer).Flush()
		<-request.Context().Done()
	}))
	defer server.Close()
	key, manifest, signature := signedRelease(t, "2026.9.28+1", server.URL+"/VerqisSetup-x64.exe")
	install, launched := installer(t, key, server, "2026.9.27+1")

	if _, err := install.Install(context.Background(), manifest, signature, Caller{Session: 1}); err != nil {
		t.Fatal(err)
	}
	if asked.Load() != 2 || len(*launched) != 1 {
		t.Errorf("asked %d times, launched %d", asked.Load(), len(*launched))
	}
}

func TestAPartLeftByAnEarlierInstallIsJoinedOnlyWhenItFits(t *testing.T) {
	for name, test := range map[string]struct {
		part []byte
		want []string
	}{
		"its own bytes": {installerBytes[:12], []string{"bytes=12-"}},
		"other bytes":   {bytes.Repeat([]byte{7}, 12), []string{"bytes=12-", ""}},
		"a whole file":  {bytes.Repeat([]byte{7}, len(installerBytes)), []string{""}},
	} {
		t.Run(name, func(t *testing.T) {
			server, ranges := breakingAt(t, 0)
			key, manifest, signature := signedRelease(t, "2026.9.28+1", server.URL+"/VerqisSetup-x64.exe")
			install, launched := installer(t, key, server, "2026.9.27+1")
			if err := os.MkdirAll(install.Directory, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(install.Directory, "VerqisSetup-x64.exe"), test.part, 0o600); err != nil {
				t.Fatal(err)
			}

			if _, err := install.Install(context.Background(), manifest, signature, Caller{Session: 1}); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(*ranges, test.want) {
				t.Errorf("asked for %q, want %q", *ranges, test.want)
			}
			if content, err := os.ReadFile((*launched)[0]); err != nil || !bytes.Equal(content, installerBytes) {
				t.Errorf("launched %q %v", content, err)
			}
		})
	}
}

func TestAReleaseAssetIsFollowedOnlyAlongHTTPS(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		t.Error("the plain server was reached by a redirect")
		_, _ = writer.Write(installerBytes)
	}))
	defer plain.Close()
	var hops atomic.Int32
	var secure *httptest.Server
	secure = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/ok":
			_, _ = writer.Write(installerBytes)
		case "/onward":
			http.Redirect(writer, request, secure.URL+"/ok", http.StatusFound)
		case "/downgrade":
			http.Redirect(writer, request, plain.URL, http.StatusFound)
		default:
			hops.Add(1)
			http.Redirect(writer, request, secure.URL+"/forever", http.StatusFound)
		}
	}))
	defer secure.Close()
	client := HTTPClient()
	client.Transport = secure.Client().Transport

	for path, wantError := range map[string]string{"/onward": "", "/downgrade": "off https", "/forever": "too many redirects"} {
		response, err := client.Get(secure.URL + path)
		if response != nil {
			response.Body.Close()
		}
		if wantError == "" && err != nil {
			t.Errorf("%s: a redirect along https was refused: %v", path, err)
		}
		if wantError != "" && (err == nil || !strings.Contains(err.Error(), wantError)) {
			t.Errorf("%s: got %v, want an error naming %q", path, err, wantError)
		}
	}
	if got := hops.Load(); got != 10 {
		t.Errorf("a loop was followed %d times, want the 10 the client allows", got)
	}
}

func TestTheSameOrAnOlderReleaseIsNotInstalled(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	key, manifest, signature := signedRelease(t, "2026.9.27+1", server.URL+"/VerqisSetup-x64.exe")
	install, launched := installer(t, key, server, "2026.9.27+1")

	if _, err := install.Install(context.Background(), manifest, signature, Caller{Session: 1}); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("the installed release went on again: %v", err)
	}
	if len(*launched) != 0 {
		t.Error("it was launched anyway")
	}
}

func TestADigestInCapitalsNamesTheSameInstaller(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(installerBytes)
	}))
	defer server.Close()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(installerBytes)
	manifest, err := json.Marshal(Manifest{
		Version: "2026.9.28+1",
		Assets: map[string]Asset{"windows-x64": {
			Name:   "VerqisSetup-x64.exe",
			URL:    server.URL + "/VerqisSetup-x64.exe",
			SHA256: strings.ToUpper(hex.EncodeToString(digest[:])),
			Size:   int64(len(installerBytes)),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	install, launched := installer(t, public, server, "2026.9.27+1")

	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(private, manifest))
	if _, err := install.Install(context.Background(), manifest, signature, Caller{Session: 1}); err != nil {
		t.Fatalf("the named installer was refused: %v", err)
	}
	if len(*launched) != 1 {
		t.Error("it was not launched")
	}
}

// refusedEarly starts an install whose installer, like a bundle that fails
// before it stops the service, has already ended.
func refusedEarly(t *testing.T, caller Caller) (*Installer, Launched) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(installerBytes)
	}))
	t.Cleanup(server.Close)
	key, manifest, signature := signedRelease(t, "2026.9.28+1", server.URL+"/VerqisSetup-x64.exe")
	install, _ := installer(t, key, server, "2026.9.27+1")
	install.Launch = func(string) (<-chan error, error) {
		ended := make(chan error, 1)
		ended <- errors.New("exit status 1618")
		return ended, nil
	}
	started, err := install.Install(context.Background(), manifest, signature, caller)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-started.Ended; err == nil {
		t.Fatal("the installer ended well")
	}
	return install, started
}

func TestAnInstallerThatEndedEarlyHasTheWindowRaisedOnceTheAskingOneClosed(t *testing.T) {
	install, started := refusedEarly(t, Caller{Session: 3, User: "S-1-5-21-1"})
	closed := false
	var raised []Relaunch

	err := RaiseRefused(install.Directory, started.Relaunch, func(until time.Time) bool {
		if !until.After(time.Now()) {
			t.Errorf("the closing window was given until %v", until)
		}
		closed = true
		return true
	}, time.Millisecond, func(relaunch Relaunch) (bool, error) {
		if !closed {
			t.Error("a window was raised while the asking one still closed")
		}
		raised = append(raised, relaunch)
		return true, nil
	})

	if err != nil || len(raised) != 1 {
		t.Fatalf("ended with %v after %d windows, want one", err, len(raised))
	}
	if raised[0].Session != 3 || raised[0].User != "S-1-5-21-1" || raised[0].Version != "2026.9.28+1" {
		t.Errorf("raised %+v, want the asking account's window", raised[0])
	}
	if _, ok, _ := ReadMarker(install.Directory); ok {
		t.Error("the marker outlived the window it promised")
	}
}

func TestAnAskingWindowThatNeverClosedGetsNoSecond(t *testing.T) {
	install, started := refusedEarly(t, Caller{Session: 3, User: "S-1-5-21-1"})
	raised := 0

	err := RaiseRefused(install.Directory, started.Relaunch, func(time.Time) bool { return false }, time.Millisecond, func(Relaunch) (bool, error) {
		raised++
		return true, nil
	})

	if !errors.Is(err, ErrWindowStayed) || raised != 0 {
		t.Errorf("ended with %v after %d windows, want none beside the open one", err, raised)
	}
	if _, ok, _ := ReadMarker(install.Directory); ok {
		t.Error("the marker of a window that stayed was left for the next start")
	}
}

func TestAnInstallerThatEndedEarlyLeavesALaterAttemptsMarker(t *testing.T) {
	install, started := refusedEarly(t, Caller{Session: 3, User: "S-1-5-21-1"})
	later := marker{Session: 4, User: "S-1-5-21-2", Version: "2026.9.29+1", Attempt: "later"}
	raised := 0

	err := RaiseRefused(install.Directory, started.Relaunch, func(time.Time) bool {
		if err := writeMarker(install.Directory, later); err != nil {
			t.Fatal(err)
		}
		return true
	}, time.Millisecond, func(Relaunch) (bool, error) {
		raised++
		return true, nil
	})

	if !errors.Is(err, ErrMarkerTaken) || raised != 0 {
		t.Errorf("ended with %v after %d windows, want to stop at the later marker", err, raised)
	}
	if read, ok, _ := ReadMarker(install.Directory); !ok || read.Attempt != later.Attempt || read.Session != later.Session {
		t.Errorf("marker: %+v %v, want the later install's", read, ok)
	}
}

func TestAMarkerRewrittenWhileTheOneBeforeIsReadIsNotTakenForExpired(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, markerName)
	if err := os.WriteFile(path, []byte(`{"session":3,"version":"2026.9.28+1","attempt":"before"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * markerLifetime)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	fresh := []byte(`{"session":4,"version":"2026.9.29+1","attempt":"fresh"}`)
	markerRead = func() {
		markerRead = func() {}
		if err := os.WriteFile(path, fresh, 0o600); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { markerRead = func() {} })

	_, _, _ = ReadMarker(directory)

	if read, ok, err := ReadMarker(directory); !ok || read.Attempt != "fresh" {
		t.Errorf("marker: %+v %v %v, want the fresh one", read, ok, err)
	}
}

// failingInstall is [install] trusting a second release that [answer] serves
// and [launch] starts.
func failingInstall(t *testing.T, install *Installer, answer http.HandlerFunc, launch func(string) (<-chan error, error)) error {
	t.Helper()
	server := httptest.NewTLSServer(answer)
	t.Cleanup(server.Close)
	key, manifest, signature := signedRelease(t, "2026.9.29+1", server.URL+"/VerqisSetup-x64.exe")
	install.Keys = append(install.Keys, key)
	install.Client = server.Client()
	install.Launch = launch
	_, err := install.Install(context.Background(), manifest, signature, Caller{Session: 4, User: "S-1-5-21-2"})
	return err
}

func TestAFailedInstallLeavesTheWindowAnEarlierOneOwes(t *testing.T) {
	launched := func(string) (<-chan error, error) { return make(chan error), nil }
	for name, fail := range map[string]func(*Installer) error{
		"download": func(install *Installer) error {
			return failingInstall(t, install, func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(http.StatusNotFound)
			}, launched)
		},
		"launch": func(install *Installer) error {
			return failingInstall(t, install, func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write(installerBytes)
			}, func(string) (<-chan error, error) { return nil, errors.New("the file is not a valid application") })
		},
	} {
		t.Run(name, func(t *testing.T) {
			install, started := refusedEarly(t, Caller{Session: 3, User: "S-1-5-21-1"})
			if err := fail(install); err == nil {
				t.Fatal("the second install went through")
			}
			var raised []Relaunch

			err := RaiseRefused(install.Directory, started.Relaunch, func(time.Time) bool { return true }, time.Millisecond, func(relaunch Relaunch) (bool, error) {
				raised = append(raised, relaunch)
				return true, nil
			})

			if err != nil || len(raised) != 1 || raised[0].Session != 3 {
				t.Errorf("ended with %v after %+v, want the first window raised once", err, raised)
			}
		})
	}
}
