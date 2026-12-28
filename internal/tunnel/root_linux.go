package tunnel

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"verqis-service/internal/dataroot"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/route"
	"verqis-service/internal/splittunnel"
	"verqis-service/internal/zapret"
)

func lastSessionPath(data string) string { return filepath.Join(data, "session.json") }

func newAppBlock(splitter *splittunnel.Manager) *killswitch.AppBlock {
	return killswitch.NewAppBlock(splitter)
}

func newKillSwitchFilters(splitter *splittunnel.Manager) killswitch.Filters {
	return &killswitch.LinuxFilters{Tracker: splitter}
}

func watchKillSwitchFilters(changed func()) (func(), error) {
	return killswitch.WatchDeletions(changed)
}

// restandFilters lays again what of ours a flush of nftables took beside the kill switch.
func restandFilters() {
	killswitch.RestandSets()
	route.RestandReplies()
	zapret.RestandCapture()
}

func sinceBoot() time.Duration {
	var info unix.Sysinfo_t
	if unix.Sysinfo(&info) != nil {
		return 0
	}
	return time.Duration(info.Uptime) * time.Second
}

// PresetDataDirectory makes the state directory root's alone. An existing one is
// taken only if root owns it and it is no link, or its owner could plant what the
// service trusts there.
func PresetDataDirectory() (string, error) {
	root := dataroot.Directory
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	info, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", errors.New("the data directory is not a directory of its own")
	}
	if status, ok := info.Sys().(*syscall.Stat_t); ok && status.Uid != 0 {
		return "", fmt.Errorf("the data directory belongs to %d, not to root", status.Uid)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return "", err
	}
	return root, nil
}
