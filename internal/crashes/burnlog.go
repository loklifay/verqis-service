package crashes

import (
	"bufio"
	"regexp"
	"strings"
	"time"

	"verqis-service/internal/logging"
)

// Install is how one run of the setup bundle went, read from its Burn log.
type Install struct {
	Started time.Time

	// Version is the bundle's own, Action its word for what was asked: `Install`,
	// `Uninstall`, `Modify`, `Repair`, `Layout`.
	Version string
	Action  string

	// Result is the apply's HRESULT, `0x0` for success, and empty for a run that
	// stopped before applying. Exit is the bundle's exit code.
	Result string
	Exit   string

	// FailedPackage is the first package whose apply failed, Error the first error
	// code the log names.
	FailedPackage string
	Error         string

	Restart string
}

var (
	// `[3FF4:2634][2026-12-10T12:07:11]i001: ...`, in the machine's local time.
	burnLine      = regexp.MustCompile(`^\[[0-9A-F]+:[0-9A-F]+\]\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\]([iwea]\d{3}): (.*)$`)
	planBegin     = regexp.MustCompile(`, action: (\w+)`)
	applied       = regexp.MustCompile(`^Applied execute package: (.+), result: (0x[0-9a-fA-F]+),`)
	applyComplete = regexp.MustCompile(`^Apply complete, result: (0x[0-9a-fA-F]+), restart: (\w+)`)
	exitCode      = regexp.MustCompile(`^Exit code: (0x[0-9a-fA-F]+)`)
	errorCode     = regexp.MustCompile(`^Error (0x[0-9a-fA-F]+):`)
	bundleVersion = regexp.MustCompile(`^Variable: WixBundleVersion = (\S+)$`)
)

// ParseInstall reads a Burn log, false for text that is not one.
func ParseInstall(text string, local *time.Location) (Install, bool) {
	var install Install
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		match := burnLine.FindStringSubmatch(strings.TrimRight(scanner.Text(), "\r"))
		if match == nil {
			continue
		}
		stamp, code, message := match[1], match[2], match[3]
		if install.Started.IsZero() {
			at, err := time.ParseInLocation("2006-01-02T15:04:05", stamp, local)
			if err != nil {
				return Install{}, false
			}
			install.Started = at
		}
		switch {
		case code == "i200":
			if action := planBegin.FindStringSubmatch(message); action != nil {
				install.Action = action[1]
			}
		case code == "i319":
			if result := applied.FindStringSubmatch(message); result != nil && install.FailedPackage == "" && result[2] != "0x0" {
				install.FailedPackage = result[1]
			}
		case code == "i399":
			if result := applyComplete.FindStringSubmatch(message); result != nil {
				install.Result, install.Restart = result[1], result[2]
			}
		case code == "i007":
			if exit := exitCode.FindStringSubmatch(message); exit != nil {
				install.Exit = exit[1]
			}
		case code == "i410":
			if version := bundleVersion.FindStringSubmatch(message); version != nil {
				install.Version = version[1]
			}
		case code[0] == 'e' && install.Error == "":
			if failure := errorCode.FindStringSubmatch(message); failure != nil {
				install.Error = failure[1]
			}
		}
	}
	if err := scanner.Err(); err != nil {
		logging.Printf("crashes: an install log was read only in part: %v", err)
	}
	return install, !install.Started.IsZero()
}
