// Package flowcond holds a traffic rule to part of the flows to its value: one
// protocol, some destination ports, or both. The filters and the proxy port
// read it, the routes never do, as a route carries no port.
package flowcond

import (
	"net/netip"
	"strings"

	"verqis.local/netkit/ruleflow"
)

// The IP protocol numbers a condition names.
const (
	TCP = ruleflow.TCP
	UDP = ruleflow.UDP
)

// Condition is the protocol and destination ports a rule holds to. The zero
// value holds every flow, as a plain rule does. It is comparable, so it keys a map.
type Condition struct {
	// Protocol is [TCP] or [UDP], zero for both.
	Protocol uint8

	// Ports is the list as written, `443,6881-6889`, empty for any port.
	Ports string
}

// Range is a span of ports, both ends included.
type Range = ruleflow.Range

// Parse reads the `network` and `ports` keys of a rule. An unknown network or an
// unreadable list is an error, as a rule read without its condition would hold every flow.
func Parse(network, ports string) (Condition, error) {
	protocol, _, err := ruleflow.Parse(network, ports)
	if err != nil {
		return Condition{}, err
	}
	return Condition{Protocol: protocol, Ports: ports}, nil
}

func (c Condition) Plain() bool { return c == Condition{} }

// Protocols are the protocols the condition holds: its own, or both. A port
// means nothing outside TCP and UDP, so a condition never reaches past them.
func (c Condition) Protocols() []uint8 {
	if c.Protocol != 0 {
		return []uint8{c.Protocol}
	}
	return []uint8{TCP, UDP}
}

// Ranges are the destination ports, nil for any. A list [Parse] did not read is nil too.
func (c Condition) Ranges() []Range {
	ranges, _ := ruleflow.Ports(c.Ports)
	return ranges
}

func (c Condition) Holds(protocol uint8, port uint16) bool {
	if protocol != TCP && protocol != UDP || c.Protocol != 0 && c.Protocol != protocol {
		return false
	}
	return ruleflow.Within(c.Ranges(), port)
}

// String names the condition in a filter's name, as `udp 443`.
func (c Condition) String() string {
	network := "tcp and udp"
	switch c.Protocol {
	case TCP:
		network = "tcp"
	case UDP:
		network = "udp"
	}
	if c.Ports == "" {
		return network
	}
	return network + " " + c.Ports
}

// Refusal is an address refused for the flows [Refusal.When] holds, every flow
// when it is plain.
type Refusal struct {
	Prefix netip.Prefix
	When   Condition
}

// Compare orders refusals by prefix, then by condition.
func (r Refusal) Compare(other Refusal) int {
	if order := r.Prefix.Compare(other.Prefix); order != 0 {
		return order
	}
	if r.When.Protocol != other.When.Protocol {
		return int(r.When.Protocol) - int(other.When.Protocol)
	}
	return strings.Compare(r.When.Ports, other.When.Ports)
}
