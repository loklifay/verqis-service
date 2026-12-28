package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"verqis-service/internal/logging"
)

var (
	ErrDownload = errors.New("the installer did not download")
	ErrDigest   = errors.New("the installer is not the one the manifest names")
	ErrLaunch   = errors.New("the installer did not start")
)

// markerName is left for the next service start: the session to raise the window in
// and the version that was promised.
const markerName = "relaunch.json"

// markerLifetime outlasts any install. An older marker belongs to one that died,
// and its session number may since be someone else's.
const markerLifetime = 30 * time.Minute

type marker struct {
	Session uint32 `json:"session"`
	User    string `json:"user,omitempty"`
	Version string `json:"version"`
	// Attempt tells this install's marker from the next one's at the same path.
	Attempt string `json:"attempt,omitempty"`
}

// markers keeps a marker's replacement apart from the removal by the attempt
// it no longer belongs to.
var markers sync.Mutex

// Caller is who asked for the install: the window is raised again in their
// session and for their account alone.
type Caller struct {
	Session uint32
	User    string
}

// Installer names every outside dependency so a test can replace them.
type Installer struct {
	Keys []ed25519.PublicKey

	// Directory is inside the service's hardened directory, so nothing can swap the
	// file between the digest and the launch.
	Directory string

	// The key of [Manifest.Assets] this machine installs.
	Platform string

	Installed func() (Version, error)
	Client    *http.Client

	// Launch starts the installer and answers how it ended, once it has.
	Launch func(path string) (<-chan error, error)
}

type Launched struct {
	Version Version
	// Relaunch is what this attempt's marker promises.
	Relaunch Relaunch
	// Ended answers how the installer ended, once it has.
	Ended <-chan error
}

// Install verifies, downloads and starts the release, and [caller]'s window is raised again once the new
// service is up. Until the installer ends the directory holds its file and this attempt's marker. An earlier
// attempt's marker stays until this one has an installer to start, and comes back when it does not.
func (i *Installer) Install(
	ctx context.Context, manifest []byte, signature string, caller Caller,
) (Launched, error) {
	release, err := Verify(i.Keys, manifest, signature)
	if err != nil {
		return Launched{}, err
	}
	version, _ := ParseVersion(release.Version)
	installed, err := i.Installed()
	if err != nil {
		return Launched{}, fmt.Errorf("the installed version is unknown: %w", err)
	}
	if !version.Newer(installed) {
		return Launched{}, fmt.Errorf("%w: %s over %s", ErrNotNewer, version, installed)
	}
	asset, err := release.AssetFor(i.Platform)
	if err != nil {
		return Launched{}, err
	}

	if err := clearDownloads(i.Directory, asset); err != nil {
		return Launched{}, fmt.Errorf("%w: %v", ErrDownload, err)
	}
	path := filepath.Join(i.Directory, asset.Name)
	if err := download(ctx, i.Client, asset, path); err != nil {
		return Launched{}, err
	}

	relaunch := Relaunch{Caller: caller, Version: version.String(), Expires: time.Now().Add(markerLifetime), Attempt: rand.Text()}
	before, err := replaceMarker(i.Directory, marker{Session: caller.Session, User: caller.User, Version: relaunch.Version, Attempt: relaunch.Attempt})
	if err != nil {
		return Launched{}, fmt.Errorf("%w: %v", ErrLaunch, err)
	}
	ended, err := i.Launch(path)
	if err != nil {
		putMarkerBack(i.Directory, relaunch.Attempt, before)
		return Launched{}, fmt.Errorf("%w: %v", ErrLaunch, err)
	}
	return Launched{Version: version, Relaunch: relaunch, Ended: ended}, nil
}

// clearDownloads empties [directory] of everything but the marker, which
// still promises the window of an attempt before, and the part of [asset] a
// lost connection left.
func clearDownloads(directory string, asset Asset) error {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == markerName {
			continue
		}
		if entry.Name() == asset.Name && entry.Type().IsRegular() && lengthOf(filepath.Join(directory, entry.Name())) < asset.Size {
			continue
		}
		if err := os.RemoveAll(filepath.Join(directory, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func writeMarker(directory string, written marker) error {
	_, err := replaceMarker(directory, written)
	return err
}

// keptMarker is a marker as it was on disk, its time included: that is what
// it expires by.
type keptMarker struct {
	content  []byte
	modified time.Time
}

// replaceMarker writes [written] and answers the marker it replaced, nil for none.
func replaceMarker(directory string, written marker) (*keptMarker, error) {
	content, err := json.Marshal(written)
	if err != nil {
		return nil, err
	}
	markers.Lock()
	defer markers.Unlock()
	path := filepath.Join(directory, markerName)
	before, err := readMarkerFileLocked(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return before, os.WriteFile(path, content, 0o600)
}

// putMarkerBack restores [before] in place of [attempt]'s marker, and leaves a
// marker another install has written since.
func putMarkerBack(directory, attempt string, before *keptMarker) {
	markers.Lock()
	defer markers.Unlock()
	if owned, err := ownsMarkerLocked(directory, attempt); err != nil || !owned {
		return
	}
	path := filepath.Join(directory, markerName)
	if before == nil {
		_ = os.Remove(path)
		return
	}
	if os.WriteFile(path, before.content, 0o600) == nil {
		_ = os.Chtimes(path, before.modified, before.modified)
	}
}

// readMarkerFileLocked reads the content before the time, from one handle: a
// marker rewritten in between is then taken for newer, never for older.
func readMarkerFileLocked(path string) (*keptMarker, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}
	markerRead()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	return &keptMarker{content: content, modified: info.ModTime()}, nil
}

// markerRead runs between reading a marker and its time.
var markerRead = func() {}

// ownsMarkerLocked answers whether the marker is [attempt]'s, an error where
// one is there that would not read.
func ownsMarkerLocked(directory, attempt string) (bool, error) {
	content, err := os.ReadFile(filepath.Join(directory, markerName))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil && markedBy(content, attempt), err
}

func markedBy(content []byte, attempt string) bool {
	var read marker
	return json.Unmarshal(content, &read) == nil && read.Attempt == attempt
}

func ownsMarker(directory, attempt string) (bool, error) {
	markers.Lock()
	defer markers.Unlock()
	return ownsMarkerLocked(directory, attempt)
}

// letGoOfMarker leaves alone a marker another install has written since. One
// held at the moment is tried again, or the next start would raise a second window.
func letGoOfMarker(directory, attempt string) {
	var err error
	for try := range markerRetry.tries {
		if try > 0 {
			time.Sleep(markerRetry.pause)
		}
		if err = dropMarker(directory, func(content []byte) bool { return markedBy(content, attempt) }); err == nil {
			return
		}
	}
	logging.Printf("update: the relaunch marker would not go and stays until it expires: %v", err)
}

// dropMarker removes the marker while it still [is] the one that was read.
func dropMarker(directory string, is func(content []byte) bool) error {
	markers.Lock()
	defer markers.Unlock()
	return dropMarkerLocked(directory, is)
}

// dropMarkerLocked answers nil for a marker already gone or not the one meant.
func dropMarkerLocked(directory string, is func(content []byte) bool) error {
	path := filepath.Join(directory, markerName)
	content, err := os.ReadFile(path)
	if err == nil && is(content) {
		err = os.Remove(path)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// HTTPClient follows redirects — a release asset answers with one — but never
// off HTTPS. No timeout of its own: each download is bounded by its caller's
// context.
func HTTPClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if request.URL.Scheme != "https" {
				return fmt.Errorf("redirected off https to %s", request.URL.Host)
			}
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

// downloadSilence is how long an answer may bring nothing before the
// connection counts as lost.
var downloadSilence = 30 * time.Second

// downloadPauses are waited before each try in a row that brought nothing new.
var downloadPauses = []time.Duration{time.Second, 3 * time.Second, 6 * time.Second}

// download goes on from what [path] holds for as long as the tries bring more
// of it. Joined parts of the wrong digest are fetched once more, from the start.
func download(ctx context.Context, client *http.Client, asset Asset, path string) error {
	furthest := lengthOf(path)
	gained, startedOver, fruitless := false, false, 0
	for {
		joined := furthest > 0
		err := fetchRest(ctx, client, asset, path)
		if err == nil {
			return nil
		}
		if errors.Is(err, ErrDigest) {
			_ = os.Remove(path)
			if !joined || startedOver {
				return err
			}
			startedOver, furthest = true, 0
			continue
		}
		if length := lengthOf(path); length > furthest {
			furthest, gained, fruitless = length, true, 0
		}
		if !gained || fruitless == len(downloadPauses) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(downloadPauses[fruitless]):
		}
		fruitless++
	}
}

// lengthOf is zero for a file that is not there.
func lengthOf(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

func fetchRest(ctx context.Context, client *http.Client, asset Asset, path string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	silence := time.AfterFunc(downloadSilence, cancel)
	defer silence.Stop()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDownload, err)
	}
	from := lengthOf(path)
	if from > 0 {
		request.Header.Set("Range", fmt.Sprintf("bytes=%d-", from))
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDownload, err)
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusOK:
		from = 0
	case from > 0 && response.StatusCode == http.StatusPartialContent:
		if !strings.HasPrefix(response.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", from)) {
			return ErrDigest
		}
	case from > 0 && response.StatusCode == http.StatusRequestedRangeNotSatisfiable:
		return ErrDigest
	default:
		return fmt.Errorf("%w: answered %d", ErrDownload, response.StatusCode)
	}

	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDownload, err)
	}
	digest := sha256.New()
	count, err := appendTo(file, from, digest, &heardReader{Reader: response.Body, silence: silence}, asset.Size)
	if err = errors.Join(err, file.Close()); err != nil {
		// A full disk gets its space back.
		if failed := (*fs.PathError)(nil); errors.As(err, &failed) {
			_ = os.Remove(path)
		}
		return fmt.Errorf("%w: %v", ErrDownload, err)
	}
	if count != asset.Size || !strings.EqualFold(hex.EncodeToString(digest.Sum(nil)), asset.SHA256) {
		return ErrDigest
	}
	return nil
}

// appendTo writes [rest] after the first [from] bytes of [file] and answers
// the length it came to, with all of it in [digest].
func appendTo(file *os.File, from int64, digest io.Writer, rest io.Reader, size int64) (int64, error) {
	if err := file.Truncate(from); err != nil {
		return 0, err
	}
	if _, err := io.Copy(digest, file); err != nil {
		return 0, err
	}
	// One byte past the size catches a longer file.
	count, err := io.Copy(io.MultiWriter(file, digest), io.LimitReader(rest, size-from+1))
	return from + count, err
}

// heardReader puts the silence off with every read that brought something.
type heardReader struct {
	io.Reader
	silence *time.Timer
}

func (r *heardReader) Read(into []byte) (int, error) {
	count, err := r.Reader.Read(into)
	if count > 0 {
		r.silence.Reset(downloadSilence)
	}
	return count, err
}

// Relaunch is the window an install promised to raise again.
type Relaunch struct {
	Caller
	Version string
	Expires time.Time
	Attempt string
}

// ErrMarkerTaken is a later install's marker in place of the one being kept.
var ErrMarkerTaken = errors.New("a later install took the marker")

// ErrOtherUser is a session another account has signed in to since the
// install, the window is not raised there.
var ErrOtherUser = errors.New("another user is signed in to the session")

// markerRetry spaces the tries at a marker that would not read or go: the
// installer or an antivirus may still hold it as the service starts.
var markerRetry = struct {
	pause time.Duration
	tries int
}{pause: time.Second, tries: 10}

// AwaitInstaller answers whether a marker is left in [directory] and [finished]
// confirmed, by the time it expires, that the installer which may have started
// this service is over. Until then a rollback can still take this service away.
func AwaitInstaller(directory string, finished func(until time.Time) bool) bool {
	info, err := os.Stat(filepath.Join(directory, markerName))
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	until := time.Now().Add(markerLifetime)
	if err == nil {
		until = info.ModTime().Add(markerLifetime)
	}
	return finished(until)
}

// ReadMarker answers the relaunch an install left for this start. One past its
// lifetime or not a marker at all is removed, unless a later install wrote it
// since. One that would not read is read again, and stays when it never did.
func ReadMarker(directory string) (Relaunch, bool, error) {
	var err error
	for try := range markerRetry.tries {
		if try > 0 {
			time.Sleep(markerRetry.pause)
		}
		var relaunch Relaunch
		var found bool
		if relaunch, found, err = readMarker(directory); err == nil {
			return relaunch, found, nil
		}
	}
	return Relaunch{}, false, err
}

func readMarker(directory string) (Relaunch, bool, error) {
	markers.Lock()
	defer markers.Unlock()
	kept, err := readMarkerFileLocked(filepath.Join(directory, markerName))
	if errors.Is(err, fs.ErrNotExist) {
		return Relaunch{}, false, nil
	}
	if err != nil {
		return Relaunch{}, false, err
	}
	var read marker
	if json.Unmarshal(kept.content, &read) != nil {
		if err := dropMarkerLocked(directory, func(now []byte) bool { return bytes.Equal(now, kept.content) }); err != nil {
			logging.Printf("update: a file that is no relaunch marker stays: %v", err)
		}
		return Relaunch{}, false, nil
	}
	expires := kept.modified.Add(markerLifetime)
	if !time.Now().Before(expires) {
		if err := dropMarkerLocked(directory, func(now []byte) bool { return markedBy(now, read.Attempt) }); err != nil {
			logging.Printf("update: an expired relaunch marker stays: %v", err)
		}
		return Relaunch{}, false, nil
	}
	return Relaunch{Caller: Caller{Session: read.Session, User: read.User}, Version: read.Version, Expires: expires, Attempt: read.Attempt}, true, nil
}

// RaiseOwed has [raise] start the window [relaunch] promises, trying again
// every [pause] while the marker lasts and is still its own, or would not read. The
// marker goes once a window started, the session changed hands or the marker expired.
func RaiseOwed(directory string, relaunch Relaunch, pause time.Duration, raise func(Relaunch) (bool, error)) error {
	defer letGoOfMarker(directory, relaunch.Attempt)
	for {
		owned, err := ownsMarker(directory, relaunch.Attempt)
		if err == nil {
			if !owned {
				return ErrMarkerTaken
			}
			var started bool
			started, err = raise(relaunch)
			if started || errors.Is(err, ErrOtherUser) {
				return err
			}
		}
		if time.Now().Add(pause).After(relaunch.Expires) {
			return fmt.Errorf("the window was not raised before the marker expired: %w", err)
		}
		time.Sleep(pause)
	}
}

// ErrWindowStayed is a window that asked for an install and never closed.
var ErrWindowStayed = errors.New("the window that asked for the install never closed")

// RaiseRefused has [raise] start the window [relaunch] promises once [closed]
// answers that the window which asked is gone, as a copy started earlier would
// hand itself over to the closing one and end with it. The marker goes when it expires.
func RaiseRefused(directory string, relaunch Relaunch, closed func(until time.Time) bool, pause time.Duration, raise func(Relaunch) (bool, error)) error {
	if !closed(relaunch.Expires) {
		letGoOfMarker(directory, relaunch.Attempt)
		return ErrWindowStayed
	}
	return RaiseOwed(directory, relaunch, pause, raise)
}

// Platform is the key of the release assets this service installs, empty off
// Windows: the per-architecture installer makes this build's architecture the
// machine's own.
func Platform() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	return "windows-" + Architecture()
}

// Architecture is this build's architecture as the releases name it.
func Architecture() string {
	if runtime.GOARCH == "amd64" {
		return "x64"
	}
	return runtime.GOARCH
}
