package tunnel

import (
	"fmt"
	"net/netip"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"

	"verqis-service/internal/route"
)

// uplinkPrefix keeps a first hop's sockets to the main table, as the session's
// own are kept: the mark goes with every socket the device opens.
func uplinkPrefix() string { return fmt.Sprintf("fwmark=%d\n", route.Mark) }

// uplinkBind needs no interface here: the mark of [uplinkPrefix] does it.
type uplinkBind struct{ conn.Bind }

func newUplinkBind(inner conn.Bind, _ uint32, _ netip.Addr) *uplinkBind {
	return &uplinkBind{Bind: inner}
}

func (*uplinkBind) Rebind(uint32) error { return nil }
