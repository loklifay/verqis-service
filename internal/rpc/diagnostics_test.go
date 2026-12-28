package rpc

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Every snapshot field by its JSON name, written out so that adding one is a
// decision: could a key, a password or a path end up in it?
var diagnosticsFields = []string{
	"dns.guard string",
	"failures.kept[].atMillis int64",
	"failures.kept[].kind string",
	"failures.kept[].scope string",
	"failures.total int",
	"crashes.programs[].atMillis int64",
	"crashes.programs[].kind string",
	"crashes.programs[].program string",
	"crashes.programs[].version string",
	"crashes.programs[].module string",
	"crashes.programs[].exception string",
	"crashes.programs[].offset string",
	"crashes.panics.count int",
	"crashes.panics.lastMillis int64",
	"crashes.panics.kind string",
	"crashes.panics.function string",
	"crashes.stacks.count int",
	"crashes.stacks.lastMillis int64",
	"crashes.installs[].startedMillis int64",
	"crashes.installs[].version string",
	"crashes.installs[].action string",
	"crashes.installs[].result string",
	"crashes.installs[].exit string",
	"crashes.installs[].failedPackage string",
	"crashes.installs[].error string",
	"crashes.installs[].restart string",
	"dns.nameRouting string",
	"dns.queries int64",
	"dns.spareAnswers int64",
	"dns.resolver string",
	"dns.resolvers []string",
	"dns.mostRoutes int",
	"dns.refusals int",
	"dns.routes int",
	"dns.slowestChangeMillis int64",
	"dns.sharedAddresses int",
	"dns.unrouted int64",
	"dns.unroutedNow int",
	"dns.transport string",
	"killSwitch.filters int",
	"killSwitch.history[].atMillis int64",
	"killSwitch.history[].cause string",
	"killSwitch.history[].chosenOnly bool",
	"killSwitch.history[].held bool",
	"killSwitch.history[].mode string",
	"killSwitch.history[].shortfall string",
	"killSwitch.history[].state string",
	"killSwitch.history[].tunnel bool",
	"killSwitch.invisibility.filters int",
	"killSwitch.invisibility.networks int",
	"killSwitch.invisibility.ports int",
	"killSwitch.invisibility.state string",
	"killSwitch.invisibility.wanted bool",
	"killSwitch.mode string",
	"killSwitch.permitted int",
	"killSwitch.persistent bool",
	"killSwitch.session bool",
	"killSwitch.shortfall string",
	"killSwitch.state string",
	"killSwitch.unreadChecks int",
	"killSwitch.verifiedAgoMillis int64",
	"network.connectivity string",
	"network.foreignTunnels[].description string",
	"network.foreignTunnels[].families []string",
	"network.foreignTunnels[].name string",
	"network.interfaces[].addresses []string",
	"network.interfaces[].description string",
	"network.interfaces[].index uint32",
	"network.interfaces[].mtu uint32",
	"network.interfaces[].name string",
	"network.interfaces[].resolvers []string",
	"network.interfaces[].state string",
	"network.loopbackResolvers []string",
	"network.routes[].destination string",
	"network.routes[].interface string",
	"network.routes[].metric uint32",
	"network.routes[].nextHop string",
	"network.routesLeft int",
	"network.unavailable []string",
	"service.architecture string",
	"service.machine string",
	"service.os string",
	"service.protocol int",
	"service.release string",
	"service.startType string",
	"service.uptimeMillis int64",
	"sessions[].connected bool",
	"sessions[].container string",
	"sessions[].durationMillis int64",
	"sessions[].end string",
	"sessions[].engineExit uint32",
	"sessions[].failure string",
	"sessions[].failureStage string",
	"sessions[].protocol string",
	"sessions[].receivedBytes uint64",
	"sessions[].sentBytes uint64",
	"sessions[].serverId string",
	"sessions[].stages[].afterMillis int64",
	"sessions[].stages[].name string",
	"sessions[].startedMillis int64",
	"sessions[].systemError uint32",
	"splitTunnel.active bool",
	"splitTunnel.appBlock.programs int",
	"splitTunnel.appBlock.refusedPackets *int64",
	"splitTunnel.chosen int",
	"splitTunnel.installed bool",
	"splitTunnel.mode string",
	"splitTunnel.reason string",
	"splitTunnel.tracked int",
	"tunnel.adapter string",
	"tunnel.handshakeGapMillis int64",
	"tunnel.handshakes int",
	"tunnel.mtu uint32",
	"tunnel.protocol string",
	"tunnel.sessionMillis int64",
	"tunnel.state string",
	"tunnel.unsettled bool",
	"tunnel.wayOut[].family string",
	"tunnel.wayOut[].index uint32",
	"tunnel.wayOut[].interface string",
	"tunnel.wayOut[].metric uint32",
	"tunnel.wayOutUnread []string",
}

// Words a secret-carrying field would use. The declared list catches the rest.
var secretWords = []string{
	"key", "secret", "password", "passphrase", "psk", "token",
	"credential", "private", "auth", "certificate", "signature",
	"salt", "seed", "cookie", "path", "endpoint",
}

func TestDiagnosticsCarriesNoSecret(t *testing.T) {
	for _, field := range diagnosticsFields {
		name := strings.ToLower(strings.SplitN(field, " ", 2)[0])
		for _, word := range secretWords {
			if strings.Contains(name, word) {
				t.Errorf("%s could carry a secret: it is named after %q", field, word)
			}
		}
	}
}

func TestDiagnosticsFieldsAreTheOnesDeclared(t *testing.T) {
	got := walkFields(t, reflect.TypeFor[DiagnosticsResult](), "")
	slices.Sort(got)

	want := slices.Clone(diagnosticsFields)
	slices.Sort(want)
	if slices.Equal(got, want) {
		return
	}
	for _, field := range got {
		if !slices.Contains(want, field) {
			t.Errorf("undeclared: %q", field)
		}
	}
	for _, field := range want {
		if !slices.Contains(got, field) {
			t.Errorf("declared and gone: %q", field)
		}
	}
}

// A map or a byte slice would let anything reach the file.
func TestDiagnosticsHasNoOpenContainer(t *testing.T) {
	var walk func(kind reflect.Type, path string)
	walk = func(kind reflect.Type, path string) {
		switch kind.Kind() {
		case reflect.Map:
			t.Errorf("%s is a map", path)
		case reflect.Interface:
			t.Errorf("%s is an interface", path)
		case reflect.Slice:
			if kind.Elem().Kind() == reflect.Uint8 {
				t.Errorf("%s is raw bytes", path)
			}
			walk(kind.Elem(), path+"[]")
		case reflect.Pointer:
			walk(kind.Elem(), path)
		case reflect.Struct:
			for index := range kind.NumField() {
				field := kind.Field(index)
				walk(field.Type, path+"."+jsonName(field))
			}
		default:
		}
	}
	walk(reflect.TypeFor[DiagnosticsResult](), "")
}

func walkFields(t *testing.T, kind reflect.Type, path string) []string {
	t.Helper()

	var found []string
	for index := range kind.NumField() {
		field := kind.Field(index)
		name := strings.TrimPrefix(path+"."+jsonName(field), ".")
		switch {
		case field.Type.Kind() == reflect.Struct:
			found = append(found, walkFields(t, field.Type, name)...)
		case field.Type.Kind() == reflect.Pointer &&
			field.Type.Elem().Kind() == reflect.Struct:
			found = append(found, walkFields(t, field.Type.Elem(), name)...)
		case field.Type.Kind() == reflect.Slice &&
			field.Type.Elem().Kind() == reflect.Struct:
			found = append(found, walkFields(t, field.Type.Elem(), name+"[]")...)
		default:
			found = append(found, name+" "+field.Type.String())
		}
	}
	return found
}

func jsonName(field reflect.StructField) string {
	tag, _, _ := strings.Cut(field.Tag.Get("json"), ",")
	if tag == "" {
		return field.Name
	}
	return tag
}
