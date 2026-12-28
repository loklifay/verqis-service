package route

import "github.com/vishvananda/netlink"

// ReadCaptures reads what [Captures] needs, skipping the addresses and
// resolvers, and of the routes only where they lead.
func ReadCaptures(own func(Interface) bool) ([]Capture, error) {
	links, err := linkList()
	if err != nil {
		return nil, err
	}
	interfaces := make([]Interface, 0, len(links))
	for _, link := range links {
		attributes := link.Attrs()
		interfaces = append(interfaces, Interface{
			Name:        attributes.Name,
			Description: link.Type(),
			Index:       uint32(attributes.Index),
			LUID:        uint64(attributes.Index),
			State:       stateOf(link),
		})
	}
	var routes []Route
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rows, err := mainRoutes(family)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if destination := prefixOf(row.Dst, family); destination.IsValid() {
				routes = append(routes, Route{Destination: destination, Index: uint32(row.LinkIndex)})
			}
		}
	}
	return Captures(interfaces, routes, own), nil
}
