package geostore

import (
	"path/filepath"
	"regexp"

	"verqis-service/internal/dataroot"
	"verqis.local/netkit/rulelist"
)

// RuleListDirectoryName holds the names and zones of rule lists, each file
// named by the SHA-256 of its bytes as a provider's table is.
const RuleListDirectoryName = "rule-lists"

var ruleListFileName = regexp.MustCompile(`^([0-9a-f]{64})\.list$`)

// RuleListFileName is the file a list with [digest] is stored under, or "" for
// a malformed digest.
func RuleListFileName(digest string) string {
	name := digest + ".list"
	if !ruleListFileName.MatchString(name) {
		return ""
	}
	return name
}

func ruleListDigestIn(fileName string) (string, bool) {
	parts := ruleListFileName.FindStringSubmatch(fileName)
	if parts == nil {
		return "", false
	}
	return parts[1], true
}

// RuleListDirectory is [RuleListDirectoryName] inside the service's data root.
func RuleListDirectory() (string, error) {
	root, err := dataroot.Root()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, RuleListDirectoryName), nil
}

// RuleListPath names one list in [RuleListDirectory], or "" for a malformed
// digest or an unknown directory.
func RuleListPath(digest string) string {
	name := RuleListFileName(digest)
	if name == "" {
		return ""
	}
	directory, err := RuleListDirectory()
	if err != nil {
		return ""
	}
	return filepath.Join(directory, name)
}

// InstallRuleList stores [list] under the digest of its bytes and answers it.
// What [rulelist.Parse] refuses is not stored.
func InstallRuleList(directory string, list Sealed) (string, error) {
	if _, err := rulelist.Parse(list.content); err != nil {
		return "", err
	}
	if err := installNamed(directory, list.digest+".list", list.content); err != nil {
		return "", err
	}
	return list.digest, nil
}

// HeldRuleLists answers the digests of the lists in [directory] whose bytes
// still hash to their name.
func HeldRuleLists(directory string) []string {
	var held []string
	for _, name := range heldNamed(directory, ruleListDigestIn, "a rule list") {
		digest, _ := ruleListDigestIn(name)
		held = append(held, digest)
	}
	return held
}

// RetainRuleLists removes every file in [directory] but the lists of [keep], as
// [RetainExtra] does.
func RetainRuleLists(directory string, keep []string) error {
	kept := make(map[string]bool, len(keep))
	for _, digest := range keep {
		if name := RuleListFileName(digest); name != "" {
			kept[name] = true
		}
	}
	return retainNamed(directory, kept)
}
