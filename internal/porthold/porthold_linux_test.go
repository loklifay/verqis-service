package porthold

import (
	"slices"
	"testing"
)

// Two listeners on 1080 (0x0438), one connection from it, one listener elsewhere.
const procNetTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0438 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 31337 1 0000000000000000 100 0 0 10 0
   1: 00000000:0438 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 31338 1 0000000000000000 100 0 0 10 0
   2: 0100007F:0438 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 40000 1 0000000000000000 20 4 30 10 -1
   3: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 50000 1 0000000000000000 100 0 0 10 0
`

func TestOnlyListenersOnThePortAreTaken(t *testing.T) {
	inodes := listeningInodes(procNetTCP, 1080)

	if !slices.Equal(inodes, []string{"31337", "31338"}) {
		t.Fatalf("the listeners on 1080 read %v", inodes)
	}
}

func TestAPortNobodyListensOnGivesNoInode(t *testing.T) {
	if inodes := listeningInodes(procNetTCP, 1081); len(inodes) != 0 {
		t.Fatalf("port 1081 reads %v", inodes)
	}
}
