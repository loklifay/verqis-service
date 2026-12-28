package bpf

import (
	"encoding/binary"
	"testing"
)

func TestAJumpCountsTheSlotsBetween(t *testing.T) {
	var program Assembler
	program.Jump(OpJeqImm, R0, 0, "out") // slot 0
	program.LoadMap(R1, 7)               // slots 1 and 2
	program.Op(OpMovImm, R0, 0, 0, 5)    // slot 3
	program.Label("out")
	program.Op(OpExit, 0, 0, 0, 0) // slot 4

	encoded, err := program.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) != 5*8 {
		t.Fatalf("%d bytes, want 40", len(encoded))
	}
	if offset := int16(binary.LittleEndian.Uint16(encoded[2:])); offset != 3 {
		t.Fatalf("jump offset %d, want 3", offset)
	}
	if encoded[8] != 0x18 || encoded[9] != R1|pseudoMapFD<<4 || binary.LittleEndian.Uint32(encoded[12:]) != 7 {
		t.Fatalf("map load % x", encoded[8:16])
	}
}

func TestAnUnknownLabelIsRefused(t *testing.T) {
	var program Assembler
	program.Jump(OpJneImm, R0, 0, "nowhere")
	if _, err := program.Bytes(); err == nil {
		t.Fatal("assembled a jump to nowhere")
	}
}
