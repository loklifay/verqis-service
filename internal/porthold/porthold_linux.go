package porthold

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"verqis-service/internal/logging"
)

func holderOf(port uint16) (Holder, bool) {
	inodes := map[string]bool{}
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		table, err := os.ReadFile(path)
		if err != nil {
			logging.Printf("port holder: %v", err)
			continue
		}
		for _, inode := range listeningInodes(string(table), port) {
			inodes[inode] = true
		}
	}
	if len(inodes) == 0 {
		return Holder{}, false
	}
	return ownerOf(inodes)
}

// listeningInodes reads /proc/net/tcp or tcp6: the local port is the hex after
// the colon, state 0A is LISTEN, the inode is the tenth field.
func listeningInodes(table string, port uint16) []string {
	var inodes []string
	for line := range strings.Lines(table) {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[3] != "0A" {
			continue
		}
		_, hex, found := strings.Cut(fields[1], ":")
		if !found {
			continue
		}
		local, err := strconv.ParseUint(hex, 16, 16)
		if err != nil || uint16(local) != port || fields[9] == "0" {
			continue
		}
		inodes = append(inodes, fields[9])
	}
	return inodes
}

// ownerOf walks every process's descriptors, which only root may read whole.
func ownerOf(inodes map[string]bool) (Holder, bool) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		logging.Printf("port holder: %v", err)
		return Holder{}, false
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		descriptors := filepath.Join("/proc", entry.Name(), "fd")
		names, err := os.ReadDir(descriptors)
		if err != nil {
			continue
		}
		for _, name := range names {
			target, err := os.Readlink(filepath.Join(descriptors, name.Name()))
			if err != nil {
				continue
			}
			inode, isSocket := strings.CutPrefix(target, "socket:[")
			if isSocket && inodes[strings.TrimSuffix(inode, "]")] {
				return Holder{PID: pid, Name: imageName(pid)}, true
			}
		}
	}
	return Holder{}, false
}

func imageName(pid int) string {
	image, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err == nil {
		return filepath.Base(strings.TrimSuffix(image, " (deleted)"))
	}
	comm, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(comm))
}
