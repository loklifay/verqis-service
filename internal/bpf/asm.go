// Package bpf assembles and loads the few small cgroup programs the service
// needs, without an eBPF library: they are a handful of instructions each.
package bpf

import (
	"encoding/binary"
	"fmt"
)

// Registers.
const (
	R0  uint8 = 0
	R1  uint8 = 1
	R2  uint8 = 2
	R3  uint8 = 3
	R4  uint8 = 4
	R6  uint8 = 6
	R10 uint8 = 10
)

// Helper numbers from include/uapi/linux/bpf.h, which x/sys/unix does not carry.
const (
	FuncMapLookupElem     = 1
	FuncMapUpdateElem     = 2
	FuncKtimeGetNs        = 5
	FuncGetCurrentPidTgid = 14
	FuncSkbLoadBytes      = 26
	FuncGetSocketCookie   = 46
)

// Opcodes the programs use.
const (
	OpMovImm   = 0xb7 // dst = imm
	OpMovReg   = 0xbf // dst = src
	OpAddImm   = 0x07 // dst += imm
	OpAndImm   = 0x57 // dst &= imm
	OpLshImm   = 0x67 // dst <<= imm
	OpRshImm   = 0x77 // dst >>= imm
	OpLoadB    = 0x71 // dst = *(u8 *)(src + off)
	OpLoadW    = 0x61 // dst = *(u32 *)(src + off)
	OpStoreW   = 0x63 // *(u32 *)(dst + off) = src
	OpStoreDW  = 0x7b // *(u64 *)(dst + off) = src
	OpStoreImm = 0x7a // *(u64 *)(dst + off) = imm
	OpAtomicDW = 0xdb // lock *(u64 *)(dst + off) += src, imm 0
	OpCall     = 0x85
	OpExit     = 0x95
	OpJeqImm   = 0x15
	OpJneImm   = 0x55
	opLoadImm  = 0x18
)

type instruction struct {
	code        uint8
	registers   uint8
	offset      int16
	immediate   int32
	jumpTo      string
	isLabelOnly bool
	label       string
}

// Assembler collects instructions. Jump names a Label, resolved by Bytes.
type Assembler struct {
	instructions []instruction
}

func (a *Assembler) Op(code, destination, source uint8, offset int16, immediate int32) {
	a.instructions = append(a.instructions, instruction{
		code: code, registers: destination | source<<4, offset: offset, immediate: immediate,
	})
}

// LoadMap puts a map descriptor into destination and takes two slots.
func (a *Assembler) LoadMap(destination uint8, descriptor int) {
	a.Op(opLoadImm, destination, pseudoMapFD, 0, int32(descriptor))
	a.Op(0, 0, 0, 0, 0)
}

// pseudoMapFD is BPF_PSEUDO_MAP_FD.
const pseudoMapFD = 1

func (a *Assembler) Jump(code, destination uint8, immediate int32, label string) {
	a.instructions = append(a.instructions, instruction{
		code: code, registers: destination, immediate: immediate, jumpTo: label,
	})
}

func (a *Assembler) Label(name string) {
	a.instructions = append(a.instructions, instruction{isLabelOnly: true, label: name})
}

func (a *Assembler) Bytes() ([]byte, error) {
	positions := map[string]int{}
	slot := 0
	for _, instruction := range a.instructions {
		if instruction.isLabelOnly {
			positions[instruction.label] = slot
			continue
		}
		slot++
	}
	encoded := make([]byte, 0, slot*8)
	slot = 0
	for _, instruction := range a.instructions {
		if instruction.isLabelOnly {
			continue
		}
		offset := instruction.offset
		if instruction.jumpTo != "" {
			target, ok := positions[instruction.jumpTo]
			if !ok {
				return nil, fmt.Errorf("no label %q", instruction.jumpTo)
			}
			offset = int16(target - slot - 1)
		}
		var word [8]byte
		word[0] = instruction.code
		word[1] = instruction.registers
		binary.LittleEndian.PutUint16(word[2:], uint16(offset))
		binary.LittleEndian.PutUint32(word[4:], uint32(instruction.immediate))
		encoded = append(encoded, word[:]...)
		slot++
	}
	return encoded, nil
}
