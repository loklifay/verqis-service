package zapret

import (
	"encoding/binary"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// equality is WinDivert's single "=", which Go spells "==".
var equality = regexp.MustCompile(`([^<>=!])=`)

// outboundDatagram is what a capture filter is asked about: an outbound UDP
// payload.
type outboundDatagram struct {
	payload []byte
}

// captures evaluates the subset of WinDivert's filter language the content
// captures use by rewriting it into a Go expression.
func captures(t *testing.T, filter string, datagram outboundDatagram) bool {
	t.Helper()
	replacer := strings.NewReplacer(
		" and ", " && ", " or ", " || ",
		"udp.", "udp_", "outbound", "outbound_",
	)
	text := equality.ReplaceAllString(replacer.Replace(filter), "$1==")
	expression, err := parser.ParseExpr(text)
	if err != nil {
		t.Fatalf("the filter did not parse as %q: %v", text, err)
	}
	return evaluate(t, expression, datagram) != 0
}

func evaluate(t *testing.T, node ast.Expr, datagram outboundDatagram) uint64 {
	t.Helper()
	switch node := node.(type) {
	case *ast.ParenExpr:
		return evaluate(t, node.X, datagram)
	case *ast.BasicLit:
		value, err := strconv.ParseUint(node.Value, 0, 64)
		if err != nil {
			t.Fatalf("a literal %q: %v", node.Value, err)
		}
		return value
	case *ast.Ident:
		switch node.Name {
		case "outbound_":
			return 1
		case "udp_PayloadLength":
			return uint64(len(datagram.payload))
		}
	case *ast.IndexExpr:
		index := evaluate(t, node.Index, datagram)
		width := map[string]uint64{"udp_Payload": 1, "udp_Payload16": 2, "udp_Payload32": 4}[node.X.(*ast.Ident).Name]
		start := index * width
		if width == 0 || start+width > uint64(len(datagram.payload)) {
			return 0
		}
		word := datagram.payload[start : start+width]
		switch width {
		case 1:
			return uint64(word[0])
		case 2:
			return uint64(binary.BigEndian.Uint16(word))
		default:
			return uint64(binary.BigEndian.Uint32(word))
		}
	case *ast.BinaryExpr:
		left, right := evaluate(t, node.X, datagram), evaluate(t, node.Y, datagram)
		truth := map[token.Token]bool{
			token.LAND: left != 0 && right != 0,
			token.LOR:  left != 0 || right != 0,
			token.EQL:  left == right,
			token.GEQ:  left >= right,
			token.LEQ:  left <= right,
			token.LSS:  left < right,
			token.GTR:  left > right,
		}
		result, known := truth[node.Op]
		if !known {
			t.Fatalf("an operator the evaluator does not know: %v", node.Op)
		}
		if result {
			return 1
		}
		return 0
	}
	t.Fatalf("a part of the filter the evaluator does not know: %T", node)
	return 0
}

// quicLongHeader is a long-header packet of [version] with [first] as its
// first byte, padded to [size].
func quicLongHeader(first byte, version uint32, size int) outboundDatagram {
	payload := make([]byte, size)
	payload[0] = first
	binary.BigEndian.PutUint32(payload[1:5], version)
	return outboundDatagram{payload: payload}
}

func TestTheQUICCaptureTakesTheInitialOfBothVersionsAndNothingElse(t *testing.T) {
	for _, tc := range []struct {
		name     string
		datagram outboundDatagram
		captured bool
	}{
		{"a v1 Initial", quicLongHeader(0xC3, 1, 1200), true},
		{"a v2 Initial", quicLongHeader(0xD3, 0x6b3343cf, 1200), true},
		{"a v1 Handshake", quicLongHeader(0xE3, 1, 1200), false},
		{"a v2 Handshake", quicLongHeader(0xF3, 0x6b3343cf, 1200), false},
		{"a v1 0-RTT", quicLongHeader(0xD3, 1, 1200), false},
		{"a v2 0-RTT", quicLongHeader(0xC3, 0x6b3343cf, 1200), false},
		{"a short header", quicLongHeader(0x43, 1, 1200), false},
		{"a v1 Initial too short to be one", quicLongHeader(0xC3, 1, 200), false},
		{"another version", quicLongHeader(0xC3, 0xff00001d, 1200), false},
		{"a random datagram", outboundDatagram{payload: []byte(strings.Repeat("\x5a", 1200))}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := captures(t, quicCapture, tc.datagram); got != tc.captured {
				t.Errorf("captured = %v, want %v", got, tc.captured)
			}
		})
	}
}

func TestTheEvaluatorReadsTheOtherCapturesAsWritten(t *testing.T) {
	stun := make([]byte, 20)
	binary.BigEndian.PutUint32(stun[4:8], 0x2112A442)
	if !captures(t, stunCapture, outboundDatagram{payload: stun}) {
		t.Error("a STUN binding request was not captured")
	}
	stun[0] = 0x40
	if captures(t, stunCapture, outboundDatagram{payload: stun}) {
		t.Error("a datagram past the STUN message types was captured")
	}
}
