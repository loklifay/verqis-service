package tunnel

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/geostore"
)

// ProviderTables are the subscription providers' tables the current session and
// the remembered one name, which a cleanup must keep as a pause, a return or a
// restart raises them again. A remembered session that would not read is an error.
func (m *Manager) ProviderTables() ([]geostore.ExtraTable, error) {
	documents, err := m.sessionDocuments()
	if err != nil {
		return nil, err
	}
	var tables []geostore.ExtraTable
	for _, raw := range documents {
		tables = append(tables, providerTablesOf(raw)...)
	}
	return tables, nil
}

// RuleLists are the digests of the rule lists the two sessions name, kept as
// [Manager.ProviderTables] are.
func (m *Manager) RuleLists() ([]string, error) {
	documents, err := m.sessionDocuments()
	if err != nil {
		return nil, err
	}
	var digests []string
	for _, raw := range documents {
		digests = append(digests, ruleListsOf(raw)...)
	}
	return digests, nil
}

// sessionDocuments are the current config and the remembered session, one
// document where they are the same.
func (m *Manager) sessionDocuments() ([][]byte, error) {
	remembered, err := m.lastSession.Read()
	if err != nil {
		return nil, err
	}
	m.mutex.Lock()
	raw := m.config
	m.mutex.Unlock()
	if bytes.Equal(raw, remembered) {
		return [][]byte{raw}, nil
	}
	return [][]byte{raw, remembered}, nil
}

var providerTableReference = regexp.MustCompile(
	`\.\./` + regexp.QuoteMeta(geostore.ExtraDirectoryName) + `/((?:geoip|geosite)-[0-9a-f]{64}\.dat)`)

func providerTablesOf(raw []byte) []geostore.ExtraTable {
	var tables []geostore.ExtraTable
	walkDocument(raw, func(node map[string]any) {
		digest, named := node["table"].(string)
		kind, _ := node["kind"].(string)
		// A rule's kind and its table's are one word.
		if named && (kind == geostore.KindGeoip || kind == geostore.KindGeosite) && geostore.ExtraFileName(kind, digest) != "" {
			tables = append(tables, geostore.ExtraTable{Kind: kind, Digest: digest})
		}
	}, func(text string) {
		for _, match := range providerTableReference.FindAllStringSubmatch(text, -1) {
			if table, ok := geostore.ExtraTableOf(match[1]); ok {
				tables = append(tables, table)
			}
		}
	})
	return tables
}

func ruleListsOf(raw []byte) []string {
	var digests []string
	walkDocument(raw, func(node map[string]any) {
		if digest, ok := node["value"].(string); ok && node["kind"] == string(dnsroute.KindList) {
			if geostore.RuleListFileName(digest) != "" {
				digests = append(digests, digest)
			}
		}
	}, func(string) {})
	return digests
}

// walkDocument reads every level of [raw]: the engines' documents travel inside
// it as strings, and other networks' servers as configs of their own.
func walkDocument(raw []byte, visitObject func(map[string]any), visitText func(string)) {
	var document any
	if json.Unmarshal(raw, &document) != nil {
		return
	}
	var visit func(value any)
	visit = func(value any) {
		switch node := value.(type) {
		case string:
			if trimmed := strings.TrimSpace(node); strings.HasPrefix(trimmed, "{") {
				var nested any
				if json.Unmarshal([]byte(trimmed), &nested) == nil {
					visit(nested)
					return
				}
			}
			visitText(node)
		case map[string]any:
			visitObject(node)
			for _, child := range node {
				visit(child)
			}
		case []any:
			for _, child := range node {
				visit(child)
			}
		}
	}
	visit(document)
}
