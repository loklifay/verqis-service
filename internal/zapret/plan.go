// Package zapret runs zapret2's winws2 beside a session, for the flows a rule
// sends past the tunnel with the DPI bypass. The component is downloaded on
// request and never shipped: antivirus software flags WinDivert.
package zapret

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// PlanKey is the config block the client writes for this engine alone.
// The routes past the tunnel come from the name rules as for any bypass.
const PlanKey = "dpiEngine"

var ErrInvalidPlan = errors.New("the DPI bypass plan is not usable")

// Plan is what the session asks of winws2. Flows go before Profiles and hold to exactly their ports, and one with
// nothing to write lets its flows through.
type Plan struct {
	Flows    []Profile `json:"flows"`
	Profiles []Profile `json:"profiles"`
	Content  []Content `json:"content"`
}

// Profile is one hostlist and how its flows are written. Arguments, when set,
// replace the translation of Strategy. All takes every named flow past the
// tunnel but the Excluded ones. TCPPorts and UDPPorts add to 80 and 443.
type Profile struct {
	Names     []string `json:"names"`
	All       bool     `json:"all"`
	Excluded  []string `json:"excluded"`
	Strategy  Strategy `json:"strategy"`
	Arguments []string `json:"arguments"`
	TCPPorts  []string `json:"tcpPorts"`
	UDPPorts  []string `json:"udpPorts"`
}

func (p Profile) asks() bool { return p.All || len(p.Names) > 0 }

// Content matches a flow no name reached, such as a voice call whose address a
// gateway handed out.
type Content struct {
	Match    string   `json:"match"`
	Strategy Strategy `json:"strategy"`
}

// Strategy mirrors the client's DpiStrategy document. Records, out-of-band
// bytes, hop limits of sacrificial segments, delays and the segment size have
// no packet-level counterpart that survives a hostlist, and are not read.
type Strategy struct {
	TLS       Stream   `json:"tls"`
	HTTP      Stream   `json:"http"`
	Datagram  Datagram `json:"datagram"`
	BlockQuic bool     `json:"blockQuic"`
}

type Stream struct {
	Split         []string `json:"split"`
	Disorder      bool     `json:"disorder"`
	Fake          bool     `json:"fake"`
	FakeHops      int      `json:"fakeHops"`
	FakeName      string   `json:"fakeName"`
	FakeRandomize bool     `json:"fakeRandomize"`
}

type Datagram struct {
	Fake *Fake `json:"fake"`
}

// Fake is a datagram sent in front of the real one. Payload is `random`,
// `zero`, `quic`, `copy` or hexadecimal bytes.
type Fake struct {
	Payload string `json:"payload"`
	Length  int    `json:"length"`
	Repeats int    `json:"repeats"`
	Hops    int    `json:"hops"`
}

// PlanFrom reads the block from a session config, false when there is none.
func PlanFrom(raw []byte) (Plan, bool, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(raw, &document); err != nil {
		return Plan{}, false, nil
	}
	block, present := document[PlanKey]
	if !present || string(block) == "null" {
		return Plan{}, false, nil
	}
	var plan Plan
	if err := json.Unmarshal(block, &plan); err != nil {
		return Plan{}, false, fmt.Errorf("%w: %v", ErrInvalidPlan, err)
	}
	for _, profile := range plan.ordered() {
		for _, names := range [][]string{profile.Names, profile.Excluded} {
			for index, name := range names {
				names[index] = strings.ToLower(strings.TrimSpace(name))
			}
		}
	}
	if err := plan.validate(); err != nil {
		return Plan{}, false, err
	}
	if plan.empty() {
		return Plan{}, false, nil
	}
	return plan, true, nil
}

func (p Plan) ordered() []Profile { return slices.Concat(p.Flows, p.Profiles) }

func (p Plan) empty() bool {
	for _, profile := range p.ordered() {
		if profile.asks() {
			return false
		}
	}
	return len(p.Content) == 0
}

func (p Plan) validate() error {
	for _, flow := range p.Flows {
		if flow.All || len(flow.Names) == 0 || len(flow.TCPPorts)+len(flow.UDPPorts) == 0 {
			return fmt.Errorf("%w: a held profile names no flows", ErrInvalidPlan)
		}
	}
	for _, profile := range p.Profiles {
		if len(profile.TCPPorts) > portEntriesAtMost || len(profile.UDPPorts) > portEntriesAtMost {
			return fmt.Errorf("%w: too many ports", ErrInvalidPlan)
		}
	}
	for _, profile := range p.ordered() {
		for _, name := range slices.Concat(profile.Names, profile.Excluded) {
			if !validName(name) {
				return fmt.Errorf("%w: a name is not a host name", ErrInvalidPlan)
			}
		}
		if err := profile.Strategy.validate(); err != nil {
			return err
		}
		if err := ValidateArguments(profile.Arguments); err != nil {
			return err
		}
		if !validPorts(profile.TCPPorts) || !validPorts(profile.UDPPorts) {
			return fmt.Errorf("%w: a port is out of range", ErrInvalidPlan)
		}
	}
	for _, content := range p.Content {
		if _, known := contentPayloads[content.Match]; !known {
			return fmt.Errorf("%w: unknown content %q", ErrInvalidPlan, content.Match)
		}
		if err := content.Strategy.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (s Strategy) validate() error {
	for _, stream := range []Stream{s.TLS, s.HTTP} {
		for _, position := range stream.Split {
			if !validPosition(position) {
				return fmt.Errorf("%w: a position is not a marker", ErrInvalidPlan)
			}
		}
		if stream.FakeName != "" && !validName(stream.FakeName) {
			return fmt.Errorf("%w: the decoy name is not a host name", ErrInvalidPlan)
		}
		if stream.FakeHops < 0 || stream.FakeHops > 255 {
			return fmt.Errorf("%w: hops out of range", ErrInvalidPlan)
		}
	}
	if fake := s.Datagram.Fake; fake != nil {
		if fake.Hops < 0 || fake.Hops > 255 || fake.Repeats < 0 || fake.Repeats > 20 ||
			fake.Length < 0 || fake.Length > maxDatagram {
			return fmt.Errorf("%w: the datagram decoy is out of range", ErrInvalidPlan)
		}
		switch fake.Payload {
		case payloadRandom, payloadZero, payloadQuic, payloadCopy, "":
		default:
			if _, err := decodeHex(fake.Payload); err != nil {
				return fmt.Errorf("%w: the datagram decoy is not hexadecimal", ErrInvalidPlan)
			}
		}
	}
	return nil
}

// validName also accepts the `^` of an entry that must not match subdomains.
func validName(name string) bool {
	name = strings.TrimPrefix(name, "^")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, character := range name {
		switch {
		case character >= 'a' && character <= 'z',
			character >= '0' && character <= '9',
			character == '-', character == '.', character == '_':
		default:
			return false
		}
	}
	return true
}

var landmarks = map[string]bool{
	"host": true, "endhost": true, "sld": true, "midsld": true, "method": true,
}

// validPosition is the grammar the client checks, which zapret2's markers
// accept as written.
func validPosition(text string) bool {
	if _, err := strconv.Atoi(text); err == nil {
		return true
	}
	cut := strings.LastIndexAny(text[min(1, len(text)):], "+-")
	landmark := text
	if cut >= 0 {
		landmark = text[:cut+1]
		if _, err := strconv.Atoi(text[cut+1:]); err != nil {
			return false
		}
	}
	return landmarks[landmark]
}

func decodeHex(text string) ([]byte, error) {
	text = strings.TrimPrefix(strings.TrimPrefix(text, "0x"), "0X")
	if text == "" || len(text)%2 != 0 || len(text)/2 > maxDatagram {
		return nil, errors.New("not hexadecimal")
	}
	out := make([]byte, len(text)/2)
	for index := range out {
		value, err := strconv.ParseUint(text[2*index:2*index+2], 16, 8)
		if err != nil {
			return nil, err
		}
		out[index] = byte(value)
	}
	return out, nil
}

const (
	portEntriesAtMost = 16

	// widestPortRange keeps a profile from capturing all traffic.
	widestPortRange = 256
)

// validPorts takes `8443` and `8000-8100`, as winws2's filters write them.
func validPorts(entries []string) bool {
	for _, entry := range entries {
		low, high, ranged := strings.Cut(entry, "-")
		if !ranged {
			high = low
		}
		first, err := strconv.Atoi(low)
		if err != nil || first < 1 || first > 65535 {
			return false
		}
		last, err := strconv.Atoi(high)
		if err != nil || last < first || last > 65535 || last-first >= widestPortRange {
			return false
		}
	}
	return true
}
