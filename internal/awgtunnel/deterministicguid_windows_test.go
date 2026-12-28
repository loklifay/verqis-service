package awgtunnel

import "testing"

// Windows knows the tunnel's network by this GUID: another value after an
// update or a reinstall is a network it has never seen, «Verqis 2».
func TestTheAdapterKeepsTheGUIDWindowsAlreadyKnowsItBy(t *testing.T) {
	const want = "{9859F93F-94C2-F1FF-4562-EC5C77C1785D}"
	if got := adapterGUID("Verqis").String(); got != want {
		t.Errorf("the adapter is %s, want %s", got, want)
	}
}
