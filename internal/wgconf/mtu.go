package wgconf

import "strings"

// NamesMTU answers whether the wg-quick [text] sets the interface's MTU: the
// parsers make a missing line 1420, while the services size such a tunnel by
// the uplink.
func NamesMTU(text string) bool {
	inInterface := false
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.ToLower(strings.TrimSpace(line))
		switch {
		case line == "[interface]":
			inInterface = true
		case line == "[peer]":
			inInterface = false
		case inInterface:
			if key, _, ok := strings.Cut(line, "="); ok && strings.TrimSpace(key) == "mtu" {
				return true
			}
		}
	}
	return false
}
