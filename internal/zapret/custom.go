package zapret

import (
	"fmt"
	"strings"
)

// Written by whoever can open the pipe, and run by a process the service
// starts as SYSTEM: only options inside a profile are taken, never one that
// names a file, and only functions that write packets.
const (
	maxArguments      = 64
	maxArgumentLength = 512
)

var profileOptions = map[string]bool{
	"--payload":    true,
	"--lua-desync": true,
	"--out-range":  true,
	"--in-range":   true,
	"--filter-l7":  true,
}

// desyncFunctions are zapret-antidpi.lua's and the two orchestrators of
// zapret-auto.lua. `luaexec` runs code it is handed and is not among them.
var desyncFunctions = map[string]bool{
	"drop": true, "send": true, "pktmod": true,
	"http_domcase": true, "http_hostcase": true, "http_methodeol": true, "http_unixeol": true,
	"synack": true, "synack_split": true, "wsize": true, "wssize": true,
	"tls_client_hello_clone": true, "syndata": true, "rst": true, "fake": true,
	"multisplit": true, "multidisorder": true, "multidisorder_legacy": true,
	"hostfakesplit": true, "fakedsplit": true, "fakeddisorder": true,
	"tcpseg": true, "oob": true, "udplen": true, "dht_dn": true,
	"circular": true, "repeater": true,
}

// functionArguments name a Lua function to call. `cond_lua` is absent: it runs any code.
var functionArguments = map[string]bool{
	"fool": true, "ipfrag": true, "hostkey": true,
	"success_detector": true, "failure_detector": true, "iff": true, "code": true,
}

// ValidateArguments accepts the options a profile may carry after its filters.
func ValidateArguments(arguments []string) error {
	if len(arguments) > maxArguments {
		return fmt.Errorf("%w: too many arguments", ErrInvalidPlan)
	}
	for _, argument := range arguments {
		if err := validateArgument(argument); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalidPlan, err)
		}
	}
	return nil
}

func validateArgument(argument string) error {
	if len(argument) > maxArgumentLength {
		return fmt.Errorf("an argument is too long")
	}
	for _, character := range argument {
		if character <= ' ' || character > '~' || strings.ContainsRune(`'"\$`+"`", character) {
			return fmt.Errorf("%q holds a character that is not allowed", argument)
		}
	}
	name, value, found := strings.Cut(argument, "=")
	if !found || value == "" || !profileOptions[name] {
		return fmt.Errorf("%q is not an option a profile may carry", name)
	}
	if name != "--lua-desync" {
		return nil
	}
	parts := strings.Split(value, ":")
	if !desyncFunctions[parts[0]] {
		return fmt.Errorf("%q is not a desync function", parts[0])
	}
	for _, part := range parts[1:] {
		key, _, _ := strings.Cut(part, "=")
		if functionArguments[key] {
			return fmt.Errorf("%q names a function", key)
		}
	}
	return nil
}
