package xray

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"

	"verqis-service/internal/jsondoc"
)

// SessionWithCurrentProxies is [raw] with every XRay document it carries in the
// form the core reads, the same rewrite the app makes of what it stores.
// It returns [raw] itself when nothing changed.
func SessionWithCurrentProxies(raw []byte) []byte {
	session, ok := jsondoc.Decode(raw)
	if !ok || !currentSession(session) {
		return raw
	}
	encoded, err := json.Marshal(session)
	if err != nil {
		return raw
	}
	return encoded
}

var documentKeys = []string{protocolXray + "_config_data", protocolSSXray + "_config_data"}

func currentSession(session map[string]any) bool {
	changed := false
	for _, key := range documentKeys {
		if data, ok := session[key].(map[string]any); ok {
			changed = currentText(data, "config", currentProxies) || changed
		}
	}
	if entry, ok := session["clientEntry"].(map[string]any); ok {
		changed = currentSession(entry) || changed
	}
	if base, ok := session["networkBase"].(map[string]any); ok {
		changed = currentNested(base) || changed
	}
	rules, _ := session["networkServers"].([]any)
	for _, rule := range rules {
		if rule, ok := rule.(map[string]any); ok {
			changed = currentNested(rule) || changed
		}
	}
	return changed
}

// currentNested rewrites the session under `config`, which the service keeps
// as an object and Android as its text.
func currentNested(holder map[string]any) bool {
	if session, ok := holder["config"].(map[string]any); ok {
		return currentSession(session)
	}
	return currentText(holder, "config", currentSession)
}

func currentText(holder map[string]any, key string, rewrite func(map[string]any) bool) bool {
	text, ok := holder[key].(string)
	if !ok {
		return false
	}
	document, ok := jsondoc.Decode([]byte(text))
	if !ok || !rewrite(document) {
		return false
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		return false
	}
	holder[key] = string(encoded)
	return true
}

// currentProxies puts each proxy outbound's one server in its settings and its
// Mux in `settings.multiplex`, answering whether any changed.
func currentProxies(document map[string]any) bool {
	outbounds, _ := document["outbounds"].([]any)
	changed := false
	for _, outbound := range outbounds {
		if outbound, ok := outbound.(map[string]any); ok {
			flat := flatServer(outbound)
			moved := multiplexInSettings(outbound)
			changed = renamedMultiplex(outbound) || moved || flat || changed
		}
	}
	return changed
}

type users int

const (
	noUsers users = iota
	oneUser
	atMostOneUser
)

// nestingOf is the list an outbound kept its server in and how many users the
// server took.
func nestingOf(outbound map[string]any) (string, users, bool) {
	switch strings.ToLower(jsondoc.Text(outbound["protocol"])) {
	case "vless", "vmess":
		return "vnext", oneUser, true
	case "trojan", "shadowsocks":
		return "servers", noUsers, true
	case "socks", "http":
		return "servers", atMostOneUser, true
	}
	return "", 0, false
}

// flatServer leaves a list of more than one server or user as it is, for the
// core to refuse.
func flatServer(outbound map[string]any) bool {
	list, taken, ok := nestingOf(outbound)
	settings, isMap := outbound["settings"].(map[string]any)
	if !ok || !isMap {
		return false
	}
	nested, listed := settings[list]
	if !listed {
		return false
	}
	if settings["address"] != nil {
		delete(settings, list)
		return true
	}
	server, ok := single(nested)
	if !ok {
		return false
	}
	user := map[string]any{}
	listedUsers := server["users"]
	empty, isList := listedUsers.([]any)
	switch {
	case taken == noUsers:
	case taken == atMostOneUser && (listedUsers == nil || isList && len(empty) == 0):
	default:
		if user, ok = single(listedUsers); !ok {
			return false
		}
	}
	delete(settings, list)
	flat := map[string]any{}
	for key, value := range server {
		if key != "users" {
			flat[key] = value
		}
	}
	for key, value := range user {
		flat[key] = value
	}
	for key, value := range settings {
		flat[key] = value
	}
	outbound["settings"] = flat
	return true
}

// multiplexInSettings moves a Mux into VLESS and VMess settings, with the older
// core's defaults: an absent concurrency is 8, a negative one bypasses Mux for TCP.
func multiplexInSettings(outbound map[string]any) bool {
	value, ok := outbound["mux"]
	if !ok {
		return false
	}
	delete(outbound, "mux")
	mux, _ := value.(map[string]any)
	settings, isMap := outbound["settings"].(map[string]any)
	enabled, _ := boolOf(mux["enabled"])
	switch strings.ToLower(jsondoc.Text(outbound["protocol"])) {
	case "vless", "vmess":
	default:
		return true
	}
	if _, has := settings["multiplex"]; !enabled || !isMap || has {
		return true
	}
	concurrency, _ := intOf(mux["concurrency"])
	if concurrency == 0 {
		concurrency = 8
	}
	xudp, _ := intOf(mux["xudpConcurrency"])
	multiplex := map[string]any{
		"maxInnerConns":     max(concurrency, 0),
		"xudpMaxInnerConns": max(xudp, 0),
	}
	if udp443 := jsondoc.Text(mux["xudpProxyUDP443"]); udp443 != "" {
		multiplex["xudpProxyUDP443"] = udp443
	}
	settings["multiplex"] = multiplex
	return true
}

// renamedLimits is what the core called the limits of a Mux until December 2026,
// and passes over now.
var renamedLimits = map[string]string{
	"concurrency":     "maxInnerConns",
	"xudpConcurrency": "xudpMaxInnerConns",
}

func renamedMultiplex(outbound map[string]any) bool {
	settings, _ := outbound["settings"].(map[string]any)
	multiplex, _ := settings["multiplex"].(map[string]any)
	changed := false
	for former, current := range renamedLimits {
		value, ok := multiplex[former]
		if !ok {
			continue
		}
		delete(multiplex, former)
		if _, has := multiplex[current]; !has {
			multiplex[current] = value
		}
		changed = true
	}
	return changed
}

func single(list any) (map[string]any, bool) {
	entries, ok := list.([]any)
	if !ok || len(entries) != 1 {
		return nil, false
	}
	entry, ok := entries[0].(map[string]any)
	return entry, ok
}

// boolOf and intOf read a value as the app reads it: a number or its text.
func boolOf(value any) (bool, bool) {
	switch typed := value.(type) {
	case bool:
		return typed, true
	case json.Number:
		number, err := typed.Float64()
		return number != 0, err == nil
	case string:
		switch typed {
		case "true", "1":
			return true, true
		case "false", "0":
			return false, true
		}
	}
	return false, false
}

func intOf(value any) (int64, bool) {
	switch typed := value.(type) {
	case json.Number:
		if number, err := typed.Int64(); err == nil {
			return number, true
		}
		number, err := typed.Float64()
		if err != nil || math.IsNaN(number) {
			return 0, false
		}
		return int64(number), true
	case string:
		number, err := strconv.ParseInt(strings.TrimSpace(typed), 10, 64)
		return number, err == nil
	}
	return 0, false
}
