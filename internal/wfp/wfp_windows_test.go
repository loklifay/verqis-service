package wfp

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A misplaced field is rejected as malformed with no hint at which one moved.
func TestStructuresMatchTheirCLayout(t *testing.T) {
	sizes := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"FWPM_DISPLAY_DATA0", unsafe.Sizeof(displayData0{}), 16},
		{"FWP_BYTE_BLOB", unsafe.Sizeof(byteBlob{}), 16},
		{"FWP_VALUE0", unsafe.Sizeof(value0{}), 16},
		{"FWP_RANGE0", unsafe.Sizeof(range0{}), 32},
		{"FWPM_ACTION0", unsafe.Sizeof(action0{}), 20},
		{"FWPM_FILTER_CONDITION0", unsafe.Sizeof(filterCondition0{}), 40},
		{"FWPM_SUBLAYER0", unsafe.Sizeof(sublayer0{}), 72},
		{"FWPM_SESSION0", unsafe.Sizeof(session0{}), 72},
		{"FWPM_FILTER0", unsafe.Sizeof(filter0{}), 200},
		{"FWPM_PROVIDER0", unsafe.Sizeof(provider0{}), 64},
		{"FWPM_FILTER_ENUM_TEMPLATE0", unsafe.Sizeof(filterEnumTemplate0{}), 72},
		{"FWPM_FILTER_SUBSCRIPTION0", unsafe.Sizeof(filterSubscription0{}), 32},
	}
	for _, size := range sizes {
		if size.got != size.want {
			t.Errorf("%s is %d bytes, want %d", size.name, size.got, size.want)
		}
	}
}

func TestFilterFieldsSitWhereTheEngineLooksForThem(t *testing.T) {
	var filter filter0
	base := uintptr(unsafe.Pointer(&filter))

	offsets := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"displayData", uintptr(unsafe.Pointer(&filter.displayData)) - base, 16},
		{"flags", uintptr(unsafe.Pointer(&filter.flags)) - base, 32},
		{"providerKey", uintptr(unsafe.Pointer(&filter.providerKey)) - base, 40},
		{"providerData", uintptr(unsafe.Pointer(&filter.providerData)) - base, 48},
		{"layerKey", uintptr(unsafe.Pointer(&filter.layerKey)) - base, 64},
		{"subLayerKey", uintptr(unsafe.Pointer(&filter.subLayerKey)) - base, 80},
		{"weight", uintptr(unsafe.Pointer(&filter.weight)) - base, 96},
		{"numFilterConditions", uintptr(unsafe.Pointer(&filter.numFilterConditions)) - base, 112},
		{"filterCondition", uintptr(unsafe.Pointer(&filter.filterCondition)) - base, 120},
		{"action", uintptr(unsafe.Pointer(&filter.action)) - base, 128},
		{"providerContextKey", uintptr(unsafe.Pointer(&filter.providerContextKey)) - base, 152},
		{"filterID", uintptr(unsafe.Pointer(&filter.filterID)) - base, 176},
		{"effectiveWeight", uintptr(unsafe.Pointer(&filter.effectiveWeight)) - base, 184},
	}
	for _, offset := range offsets {
		if offset.got != offset.want {
			t.Errorf("FWPM_FILTER0.%s is at %d, want %d", offset.name, offset.got, offset.want)
		}
	}
}

func TestSessionFieldsSitWhereTheEngineLooksForThem(t *testing.T) {
	var session session0
	base := uintptr(unsafe.Pointer(&session))

	offsets := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"displayData", uintptr(unsafe.Pointer(&session.displayData)) - base, 16},
		{"flags", uintptr(unsafe.Pointer(&session.flags)) - base, 32},
		{"txnWaitTimeoutInMSec", uintptr(unsafe.Pointer(&session.txnWaitTimeoutInMSec)) - base, 36},
		{"processId", uintptr(unsafe.Pointer(&session.processID)) - base, 40},
		{"sid", uintptr(unsafe.Pointer(&session.sid)) - base, 48},
		{"username", uintptr(unsafe.Pointer(&session.username)) - base, 56},
		{"kernelMode", uintptr(unsafe.Pointer(&session.kernelMode)) - base, 64},
	}
	for _, offset := range offsets {
		if offset.got != offset.want {
			t.Errorf("FWPM_SESSION0.%s is at %d, want %d", offset.name, offset.got, offset.want)
		}
	}
}

func TestProviderFieldsSitWhereTheEngineLooksForThem(t *testing.T) {
	var provider provider0
	base := uintptr(unsafe.Pointer(&provider))

	offsets := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"displayData", uintptr(unsafe.Pointer(&provider.displayData)) - base, 16},
		{"flags", uintptr(unsafe.Pointer(&provider.flags)) - base, 32},
		{"providerData", uintptr(unsafe.Pointer(&provider.providerData)) - base, 40},
		{"serviceName", uintptr(unsafe.Pointer(&provider.serviceName)) - base, 56},
	}
	for _, offset := range offsets {
		if offset.got != offset.want {
			t.Errorf("FWPM_PROVIDER0.%s is at %d, want %d", offset.name, offset.got, offset.want)
		}
	}
}

// A moved template field is read as another layer or action mask, and the listing
// comes back empty from a machine that is still blocking.
func TestEnumTemplateFieldsSitWhereTheEngineLooksForThem(t *testing.T) {
	var template filterEnumTemplate0
	base := uintptr(unsafe.Pointer(&template))

	offsets := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"layerKey", uintptr(unsafe.Pointer(&template.layerKey)) - base, 8},
		{"enumType", uintptr(unsafe.Pointer(&template.enumType)) - base, 24},
		{"flags", uintptr(unsafe.Pointer(&template.flags)) - base, 28},
		{"providerContextTemplate", uintptr(unsafe.Pointer(&template.providerContextTemplate)) - base, 32},
		{"numFilterConditions", uintptr(unsafe.Pointer(&template.numFilterConditions)) - base, 40},
		{"filterCondition", uintptr(unsafe.Pointer(&template.filterCondition)) - base, 48},
		{"actionMask", uintptr(unsafe.Pointer(&template.actionMask)) - base, 56},
		{"calloutKey", uintptr(unsafe.Pointer(&template.calloutKey)) - base, 64},
	}
	for _, offset := range offsets {
		if offset.got != offset.want {
			t.Errorf("FWPM_FILTER_ENUM_TEMPLATE0.%s is at %d, want %d",
				offset.name, offset.got, offset.want)
		}
	}
}

func TestSubscriptionFieldsSitWhereTheEngineLooksForThem(t *testing.T) {
	var subscription filterSubscription0
	base := uintptr(unsafe.Pointer(&subscription))

	if flags := uintptr(unsafe.Pointer(&subscription.flags)) - base; flags != 8 {
		t.Errorf("FWPM_FILTER_SUBSCRIPTION0.flags is at %d, want 8", flags)
	}
	if session := uintptr(unsafe.Pointer(&subscription.sessionKey)) - base; session != 12 {
		t.Errorf("FWPM_FILTER_SUBSCRIPTION0.sessionKey is at %d, want 12", session)
	}
}

func TestLifetimeFlagsLandInTheFlagsField(t *testing.T) {
	display, err := newDisplayData("test", "")
	if err != nil {
		t.Fatalf("could not name a filter: %v", err)
	}

	cases := []struct {
		name   string
		wanted Filter
		want   uint32
	}{
		{"neither", Filter{}, 0},
		{"persistent", Filter{Persistent: true}, filterFlagPersistent},
		{"boot-time", Filter{BootTime: true}, filterFlagBootTime},
	}
	for _, wanted := range cases {
		if got := newFilter0(wanted.wanted, display, nil).flags; got != wanted.want {
			t.Errorf("%s: flags are %#x, want %#x", wanted.name, got, wanted.want)
		}
	}
}

// WFP refuses a persistent filter in a sublayer that is not persistent.
func TestSublayerAndProviderCarryTheirPersistentFlag(t *testing.T) {
	if sublayerFlagPersistent != 0x00000001 || providerFlagPersistent != 0x00000001 {
		t.Fatalf("the persistent flags are %#x and %#x, want the values of fwpmtypes.h",
			sublayerFlagPersistent, providerFlagPersistent)
	}
	if filterFlagPersistent&filterFlagBootTime != 0 {
		t.Error("the two filter lifetimes share a bit, so neither could be told apart")
	}
}

func composed(filters ...Filter) string {
	var composition Composition
	for _, filter := range filters {
		composition.Add(ComposedOf(filter))
	}
	return composition.Digest()
}

// What a filter decides is its composition, what names or keeps it is not.
func TestACompositionIsWhatTheFiltersDecide(t *testing.T) {
	application, err := CurrentApplicationID()
	if err != nil {
		t.Skipf("no application identity: %v", err)
	}
	defer application.Free()
	permit := Filter{
		Name:   "resolver",
		Layer:  LayerAuthConnectV4,
		Weight: 12,
		Permit: true,
		Conditions: []Condition{
			RemoteAddress(netip.MustParseAddr("1.1.1.1")),
			RemotePort(53),
			Protocol(17),
		},
	}
	own := Filter{Layer: LayerAuthConnectV6, Weight: 13, Permit: true, Conditions: []Condition{ApplicationID(application)}}
	block := Filter{Layer: LayerAuthConnectV6, Weight: 1, Conditions: []Condition{
		RemotePrefix(netip.MustParsePrefix("fe80::/10")),
		LocalInterface(42),
	}}

	reordered := permit
	reordered.Conditions = []Condition{permit.Conditions[2], permit.Conditions[0], permit.Conditions[1]}
	renamed := permit
	renamed.Name, renamed.Key, renamed.Persistent = "elsewhere", windows.GUID{Data1: 7}, true
	if composed(permit, own, block) != composed(block, own, reordered) ||
		composed(permit, own, block) != composed(renamed, own, block) {
		t.Error("the same decisions in another order or under another name compose differently")
	}

	for name, change := range map[string]struct{ was, is Filter }{
		"another address": {permit, Filter{Layer: permit.Layer, Weight: permit.Weight, Permit: true, Conditions: []Condition{
			RemoteAddress(netip.MustParseAddr("1.0.0.1")), RemotePort(53), Protocol(17),
		}}},
		"a block for a permit": {permit, Filter{Layer: permit.Layer, Weight: permit.Weight, Conditions: permit.Conditions}},
		"another weight":       {permit, Filter{Layer: permit.Layer, Weight: 3, Permit: true, Conditions: permit.Conditions}},
		"another prefix": {block, Filter{Layer: block.Layer, Weight: block.Weight, Conditions: []Condition{
			RemotePrefix(netip.MustParsePrefix("fe80::/11")), LocalInterface(42),
		}}},
		"another interface": {block, Filter{Layer: block.Layer, Weight: block.Weight, Conditions: []Condition{
			RemotePrefix(netip.MustParsePrefix("fe80::/10")), LocalInterface(43),
		}}},
		"a range for its first port": {permit, Filter{Layer: permit.Layer, Weight: permit.Weight, Permit: true, Conditions: []Condition{
			RemoteAddress(netip.MustParseAddr("1.1.1.1")), RemotePortRange(53, 54), Protocol(17),
		}}},
	} {
		if composed(change.was, own) == composed(change.is, own) {
			t.Errorf("%s composes as the filter it replaced", name)
		}
	}
	spanned := Filter{Layer: LayerAuthConnectV4, Conditions: []Condition{RemotePortRange(6881, 6889)}}
	for name, other := range map[string]Filter{
		"another low end":  {Layer: LayerAuthConnectV4, Conditions: []Condition{RemotePortRange(6880, 6889)}},
		"another high end": {Layer: LayerAuthConnectV4, Conditions: []Condition{RemotePortRange(6881, 6890)}},
	} {
		if composed(spanned) == composed(other) {
			t.Errorf("%s composes as the range it replaced", name)
		}
	}
	if RemotePortRange(1, 2).matchType() != matchRange || RemotePort(1).matchType() != matchEqual {
		t.Error("a range is not matched as one, or a port is")
	}
	if composed() != "" {
		t.Error("nothing composes as something")
	}
}

// A block without conditions holds the whole layer, one with them only what they match.
func TestACompositionCountsItsBlocksByWhatNarrowsThem(t *testing.T) {
	var composition Composition
	for _, filter := range []Filter{
		{Layer: LayerAuthConnectV4},
		{Layer: LayerAuthConnectV6},
		{Layer: LayerAuthConnectV4, Conditions: []Condition{LocalInterface(42)}},
		{Layer: LayerAuthConnectV4, Weight: 12, Permit: true},
	} {
		composition.Add(ComposedOf(filter))
	}
	if unconditional, conditional := composition.Blocks(); unconditional != 2 || conditional != 1 {
		t.Errorf("%d unconditional and %d conditional blocks, want 2 and 1", unconditional, conditional)
	}
}

// A program on a share is named from its path alone, so the name made here has to
// be the very bytes the engine makes for a file it can open.
func TestADeviceApplicationIDIsTheOneTheEngineMakes(t *testing.T) {
	engine, err := ApplicationIDOf(`C:\Windows\System32\PING.EXE`)
	if err != nil {
		t.Skipf("the engine names nothing here: %v", err)
	}
	defer engine.Free()
	answered := unsafe.Slice(engine.blob.data, engine.blob.size)
	device := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(engine.blob.data)), engine.blob.size/2))

	made, err := DeviceApplicationID(strings.ToUpper(device))
	if err != nil {
		t.Fatal(err)
	}
	defer made.Free()
	if got := unsafe.Slice(made.blob.data, made.blob.size); !bytes.Equal(got, answered) {
		t.Errorf("made %q, the engine made %q", got, answered)
	}
}
