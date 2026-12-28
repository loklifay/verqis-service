// Package jsondoc reads scalars out of client documents decoded with UseNumber,
// so that a number keeps its written form.
package jsondoc

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Text is the value as written, or "" for an object, an array or a missing key.
func Text(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case json.Number:
		return typed.String()
	case bool:
		if typed {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

// Field is Text of one key, without the spaces around it.
func Field(source map[string]any, key string) string {
	return strings.TrimSpace(Text(source[key]))
}

// Texts reads [key] as a list of strings, skipping anything that is not one.
func Texts(source map[string]any, key string) []string {
	listed, _ := source[key].([]any)
	texts := make([]string, 0, len(listed))
	for _, item := range listed {
		if text, ok := item.(string); ok && text != "" {
			texts = append(texts, text)
		}
	}
	return texts
}

// Decode reads a client document with its numbers kept as they were written.
func Decode(raw []byte) (map[string]any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var document map[string]any
	if decoder.Decode(&document) != nil {
		return nil, false
	}
	return document, true
}

// ProtocolData is the `<protocol>_config_data` object of the document.
func ProtocolData(document map[string]any, protocol string) (map[string]any, bool) {
	data, ok := document[protocol+"_config_data"].(map[string]any)
	return data, ok
}
