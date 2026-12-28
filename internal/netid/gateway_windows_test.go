package netid

import (
	"testing"
	"unsafe"
)

func TestTheNeighbourRowIsLaidOutAsTheSystemReadsIt(t *testing.T) {
	var row neighbourRow
	for name, offsets := range map[string][2]uintptr{
		"interface index": {unsafe.Offsetof(row.interfaceIndex), 28},
		"interface LUID":  {unsafe.Offsetof(row.interfaceLUID), 32},
		"address":         {unsafe.Offsetof(row.physicalAddress), 40},
		"address length":  {unsafe.Offsetof(row.physicalAddressLength), 72},
		"size":            {unsafe.Sizeof(row), 88},
	} {
		if offsets[0] != offsets[1] {
			t.Errorf("%s is at %d, want %d", name, offsets[0], offsets[1])
		}
	}
}
