package netid

import (
	"testing"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// The structures are read from memory wlanapi.dll allocated, a field of the wrong
// width would shift the SSID without anything noticing.
func TestTheStructuresAreTheOnesTheAPIWrites(t *testing.T) {
	for _, expected := range []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"DOT11_SSID", unsafe.Sizeof(dot11SSID{}), 36},
		{"WLAN_ASSOCIATION_ATTRIBUTES", unsafe.Sizeof(wlanAssociationAttributes{}), 68},
		{"WLAN_SECURITY_ATTRIBUTES", unsafe.Sizeof(wlanSecurityAttributes{}), 16},
		{"WLAN_CONNECTION_ATTRIBUTES", unsafe.Sizeof(wlanConnectionAttributes{}), 604},
		{"WLAN_INTERFACE_INFO", unsafe.Sizeof(wlanInterfaceInfo{}), 532},
	} {
		if expected.got != expected.want {
			t.Errorf("sizeof(%s) = %d, want %d", expected.name, expected.got, expected.want)
		}
	}

	if offset := unsafe.Offsetof(wlanConnectionAttributes{}.Association); offset != 520 {
		t.Errorf("the association attributes sit at %d, want 520", offset)
	}
	if offset := unsafe.Offsetof(wlanAssociationAttributes{}.SSID); offset != 0 {
		t.Errorf("the SSID sits at %d, want 0", offset)
	}
}

func TestTheNameIsReadUpToItsLength(t *testing.T) {
	var ssid dot11SSID
	copy(ssid.SSID[:], "Home network\x00leftovers")
	ssid.Length = uint32(len("Home network"))

	if name := ssidText(ssid); name != "Home network" {
		t.Errorf("name = %q, want %q", name, "Home network")
	}
}

func TestALengthThatIsNoNameGivesNone(t *testing.T) {
	for name, length := range map[string]uint32{
		"hidden":     0,
		"impossible": dot11SSIDMaxLength + 1,
	} {
		ssid := dot11SSID{Length: length}
		copy(ssid.SSID[:], "something")
		if got := ssidText(ssid); got != "" {
			t.Errorf("%s: name = %q, want none", name, got)
		}
	}
}

func TestANameThatIsNotTextIsDropped(t *testing.T) {
	ssid := dot11SSID{Length: 3}
	ssid.SSID[0], ssid.SSID[1], ssid.SSID[2] = 0xff, 0xfe, 0xfd

	if name := ssidText(ssid); name != "" {
		t.Errorf("name = %q, want none", name)
	}
}

func TestANameOfTheFullLengthIsKept(t *testing.T) {
	var ssid dot11SSID
	full := "abcdefghijklmnopqrstuvwxyz012345"
	copy(ssid.SSID[:], full)
	ssid.Length = dot11SSIDMaxLength

	if name := ssidText(ssid); name != full {
		t.Errorf("name = %q, want the whole array", name)
	}
}

func TestTheInterfaceListIsWalkedPastItsDeclaredEnd(t *testing.T) {
	buffer := struct {
		list  wlanInterfaceInfoList
		extra [2]wlanInterfaceInfo
	}{}
	buffer.list.Count = 3
	buffer.list.Items[0].GUID = windows.GUID{Data1: 1}
	buffer.extra[0].GUID = windows.GUID{Data1: 2}
	buffer.extra[1].GUID = windows.GUID{Data1: 3}

	walked := wlanInterfaces(&buffer.list)
	if len(walked) != 3 {
		t.Fatalf("walked %d interfaces, want 3", len(walked))
	}
	for index, adapter := range walked {
		if adapter.GUID.Data1 != uint32(index+1) {
			t.Errorf("interface %d is %v", index, adapter.GUID)
		}
	}
}

func TestAnEmptyListIsWalkedWithoutReadingAnything(t *testing.T) {
	if walked := wlanInterfaces(&wlanInterfaceInfoList{}); walked != nil {
		t.Errorf("walked %v, want nothing", walked)
	}
	if walked := wlanInterfaces(nil); walked != nil {
		t.Errorf("walked %v over no list at all", walked)
	}
}

// The call itself needs a wireless adapter and is checked by hand.
func TestAskingAboutAnInterfaceThatIsNotThereIsQuiet(t *testing.T) {
	if name := ssidOf(windows.GUID{Data1: 0xdeadbeef}); name != "" {
		t.Errorf("name = %q, want none", name)
	}
}

// A wrong IID or slot fails here instead of naming no network at all.
func TestEveryWlanProfileIsAnAdapterOfThisMachine(t *testing.T) {
	visited, named := 0, 0
	err := eachWlanProfile(func(adapter windows.GUID, ssid string) {
		visited++
		if _, err := winipcfg.LUIDFromGUID(&adapter); err != nil {
			t.Errorf("the adapter %v is no interface of this machine: %v", adapter, err)
		}
		if !utf8.ValidString(ssid) {
			t.Errorf("the SSID %q is not text", ssid)
		}
		if ssid != "" {
			named++
		}
	})
	if err != nil {
		t.Fatalf("eachWlanProfile() failed: %v", err)
	}
	if visited == 0 {
		t.Skip("this machine has no wireless connection to read")
	}
	// Only the connected profile has a name, the saved ones answer none.
	t.Logf("%d WLAN profiles, %d of them named", visited, named)
}

func TestTheRuntimeNamesNoInterfaceThatIsNotThere(t *testing.T) {
	if name := connectedSSID(windows.GUID{Data1: 0xdeadbeef}); name != "" {
		t.Errorf("name = %q, want none", name)
	}
}

// The slots as windows.networking.connectivity.h of SDK 10.0.26100 orders them.
func TestTheVtablesMatchTheWindowsDeclarations(t *testing.T) {
	var head inspectable
	var statics networkInformationStaticsVtbl
	var view profileViewVtbl
	var profile connectionProfileVtbl
	var second connectionProfile2Vtbl
	var adapter networkAdapterVtbl
	var details wlanConnectionProfileDetailsVtbl

	for _, check := range []struct {
		method string
		offset uintptr
		want   uintptr
	}{
		{"IInspectable::QueryInterface", unsafe.Offsetof(head.queryInterface), 0},
		{"IInspectable::AddRef", unsafe.Offsetof(head.addRef), 1},
		{"IInspectable::Release", unsafe.Offsetof(head.release), 2},
		{"IInspectable::GetIids", unsafe.Offsetof(head.getIids), 3},
		{"IInspectable::GetRuntimeClassName", unsafe.Offsetof(head.getRuntimeClassName), 4},
		{"IInspectable::GetTrustLevel", unsafe.Offsetof(head.getTrustLevel), 5},
		{"INetworkInformationStatics::GetConnectionProfiles", unsafe.Offsetof(statics.getConnectionProfiles), 6},
		{"IVectorView::GetAt", unsafe.Offsetof(view.getAt), 6},
		{"IVectorView::get_Size", unsafe.Offsetof(view.getSize), 7},
		{"IConnectionProfile::get_ProfileName", unsafe.Offsetof(profile.getProfileName), 6},
		{"IConnectionProfile::GetNetworkConnectivityLevel", unsafe.Offsetof(profile.getNetworkConnectivityLevel), 7},
		{"IConnectionProfile::GetNetworkNames", unsafe.Offsetof(profile.getNetworkNames), 8},
		{"IConnectionProfile::GetConnectionCost", unsafe.Offsetof(profile.getConnectionCost), 9},
		{"IConnectionProfile::GetDataPlanStatus", unsafe.Offsetof(profile.getDataPlanStatus), 10},
		{"IConnectionProfile::get_NetworkAdapter", unsafe.Offsetof(profile.getNetworkAdapter), 11},
		{"IConnectionProfile2::get_IsWwanConnectionProfile", unsafe.Offsetof(second.getIsWwanConnectionProfile), 6},
		{"IConnectionProfile2::get_IsWlanConnectionProfile", unsafe.Offsetof(second.getIsWlanConnectionProfile), 7},
		{"IConnectionProfile2::get_WwanConnectionProfileDetails", unsafe.Offsetof(second.getWwanConnectionProfileDetails), 8},
		{"IConnectionProfile2::get_WlanConnectionProfileDetails", unsafe.Offsetof(second.getWlanConnectionProfileDetails), 9},
		{"INetworkAdapter::get_OutboundMaxBitsPerSecond", unsafe.Offsetof(adapter.getOutboundMaxBitsPerSecond), 6},
		{"INetworkAdapter::get_InboundMaxBitsPerSecond", unsafe.Offsetof(adapter.getInboundMaxBitsPerSecond), 7},
		{"INetworkAdapter::get_IanaInterfaceType", unsafe.Offsetof(adapter.getIanaInterfaceType), 8},
		{"INetworkAdapter::get_NetworkItem", unsafe.Offsetof(adapter.getNetworkItem), 9},
		{"INetworkAdapter::get_NetworkAdapterId", unsafe.Offsetof(adapter.getNetworkAdapterID), 10},
		{"IWlanConnectionProfileDetails::GetConnectedSsid", unsafe.Offsetof(details.getConnectedSsid), 6},
	} {
		if got := check.offset / unsafe.Sizeof(uintptr(0)); got != check.want {
			t.Errorf("%s sits in slot %d, want %d", check.method, got, check.want)
		}
	}
}
