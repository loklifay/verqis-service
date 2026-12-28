package route

import (
	"errors"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// dumpAttempts bounds the retries of a dump the kernel interrupted.
const dumpAttempts = 5

// consistent repeats [dump] while the kernel says the table changed under it,
// as it does the moment the network changes: such a route dump returns nothing,
// and the default route reads as gone (upstream #3244).
func consistent[T any](dump func() ([]T, error)) ([]T, error) {
	for attempt := 1; ; attempt++ {
		rows, err := dump()
		if !errors.Is(err, netlink.ErrDumpInterrupted) || attempt == dumpAttempts {
			return rows, err
		}
	}
}

func linkList() ([]netlink.Link, error) { return consistent(netlink.LinkList) }

func mainRoutes(family int) ([]netlink.Route, error) {
	return tableRoutes(family, unix.RT_TABLE_MAIN)
}

func tableRoutes(family, table int) ([]netlink.Route, error) {
	return consistent(func() ([]netlink.Route, error) {
		return netlink.RouteListFiltered(family, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	})
}

func addrList(link netlink.Link, family int) ([]netlink.Addr, error) {
	return consistent(func() ([]netlink.Addr, error) { return netlink.AddrList(link, family) })
}
