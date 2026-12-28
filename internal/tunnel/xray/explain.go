package xray

import (
	"errors"
	"net/netip"

	"github.com/xtls/xray-core/app/router"
	routingsession "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

// ErrNoRouter is a core without a routing section.
var ErrNoRouter = errors.New("the core has no router")

// Route is what the core's router chose for one connection: the outbound and the
// ruleTag of the matching rule.
type Route struct {
	Address  string `json:"address,omitempty"`
	Outbound string `json:"outbound"`
	RuleTag  string `json:"ruleTag,omitempty"`

	// Matched is false when no rule matched and the first outbound takes the
	// connection.
	Matched bool `json:"matched"`
}

// explainedPort: the question is almost always about a page.
const explainedPort = 443

// Explain asks the core's own router where a connection named [name] to each of
// [addresses] goes, with the context built as sniffing builds it. A copy lives
// in the client for the Android core.
func Explain(instance *core.Instance, name string, addresses []netip.Addr) ([]Route, error) {
	rules := instance.Router
	if rules == nil {
		return nil, ErrNoRouter
	}
	fallback := ""
	if handler := instance.Outbound.GetDefaultHandler(); handler != nil {
		fallback = handler.Tag()
	}

	if len(addresses) == 0 {
		return []Route{pick(rules, fallback, name, netip.Addr{})}, nil
	}
	routes := make([]Route, 0, len(addresses))
	for _, address := range addresses {
		routes = append(routes, pick(rules, fallback, name, address.Unmap()))
	}
	return routes, nil
}

func pick(rules *router.Router, fallback string, name string, address netip.Addr) Route {
	named := net.TCPDestination(net.DomainAddress(name), explainedPort)
	target := &session.Outbound{Target: named}
	answer := Route{Outbound: fallback}
	if address.IsValid() {
		target.Target = net.TCPDestination(net.IPAddress(address.AsSlice()), explainedPort)
		if name != "" {
			target.RouteTarget = named
		}
		answer.Address = address.String()
	}

	// Any error means the default outbound, as the dispatcher reads it.
	route, err := rules.PickRoute(&routingsession.Context{
		Outbound: target,
		Content:  &session.Content{Protocol: "tls"},
	})
	if err != nil {
		return answer
	}
	answer.Outbound = route.GetOutboundTag()
	answer.RuleTag = route.GetRuleTag()
	answer.Matched = true
	return answer
}
