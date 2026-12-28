package tunnel

import (
	"path/filepath"
	"slices"
	"strings"
	"verqis-service/internal/jsondoc"
)

// AppSplit is the application half of the client policy, under the same keys as on
// Android, where the values 0, 1 and 2 are the contract.
type AppSplit struct {
	// "off", "include" or "exclude", spelled as the driver package spells them.
	Mode string

	// Executable paths as the screen collected them. Never logged.
	Paths []string

	// Strict closes the tunnel to programs outside an including list, the
	// toggle that on Android refuses a flow by its owner.
	Strict bool
}

func (a AppSplit) Wanted() bool { return a.Mode != "off" && len(a.Paths) > 0 }

// ownProgramsIn names the client programs in [directory], found from the
// service's side since a boot-time rule has no caller.
func ownProgramsIn(directory string) []string {
	programs := make([]string, 0, len(ownProgramNames))
	for _, name := range ownProgramNames {
		programs = append(programs, filepath.Join(directory, name))
	}
	return programs
}

// keeping keeps [own] inside the tunnel under either list, for the client's own
// traffic. An empty list stays empty, since include with nothing chosen is off.
func (a AppSplit) keeping(own []string) AppSplit {
	if len(a.Paths) == 0 || len(own) == 0 {
		return a
	}
	contains := func(list []string, path string) bool {
		return slices.ContainsFunc(list, func(item string) bool { return samePath(item, path) })
	}
	kept := a
	switch a.Mode {
	case "include":
		kept.Paths = slices.Clone(a.Paths)
		for _, program := range own {
			if !contains(a.Paths, program) {
				kept.Paths = append(kept.Paths, program)
			}
		}
	case "exclude":
		kept.Paths = slices.DeleteFunc(slices.Clone(a.Paths), func(path string) bool {
			return contains(own, path)
		})
	}
	return kept
}

func AppSplitFrom(raw []byte) AppSplit {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return AppSplit{Mode: "off"}
	}
	return appSplitOf(document)
}

func appSplitOf(document map[string]any) AppSplit {
	split := AppSplit{Mode: "off"}
	paths := stringList(document["splitTunnelApps"])
	if len(paths) == 0 {
		return split
	}

	switch splitModeOf(document, "appSplitTunnelType") {
	case splitInclude:
		split.Mode = "include"
	case splitExclude:
		split.Mode = "exclude"
	default:
		return split
	}
	split.Paths = paths
	split.Strict = field(document, "strictSplitTunnel") == "true"
	return split
}

// ReconnectOnNetworkChange reads "reconnect automatically", absent means yes.
func ReconnectOnNetworkChange(raw []byte) bool {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return true
	}
	return reconnectsOnNetworkChange(document)
}

func reconnectsOnNetworkChange(document map[string]any) bool {
	return field(document, "reconnectOnNetworkChange") != "false"
}

func stringList(value any) []string {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	items := make([]string, 0, len(list))
	for _, item := range list {
		if text := strings.TrimSpace(jsondoc.Text(item)); text != "" {
			items = append(items, text)
		}
	}
	return items
}
