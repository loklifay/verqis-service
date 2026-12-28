package route

import "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

// ReadCaptures reads what [Captures] needs, skipping the slow addresses and
// resolvers, and of the routes only where they lead.
func ReadCaptures(own func(Interface) bool) ([]Capture, error) {
	rows, err := interfaceRows()
	if err != nil {
		return nil, err
	}
	interfaces := make([]Interface, 0, len(rows))
	for _, row := range rows {
		interfaces = append(interfaces, Interface{
			Name:        row.Alias(),
			Description: row.Description(),
			Index:       row.InterfaceIndex,
			LUID:        uint64(row.InterfaceLUID),
			State:       operStatusName(row.OperStatus),
		})
	}
	table, err := winipcfg.GetIPForwardTable2(familyAny)
	if err != nil {
		return nil, err
	}
	routes := make([]Route, 0, len(table))
	for _, row := range table {
		if destination := row.DestinationPrefix.Prefix(); destination.IsValid() {
			routes = append(routes, Route{Destination: destination, Index: row.InterfaceIndex})
		}
	}
	return Captures(interfaces, routes, own), nil
}
