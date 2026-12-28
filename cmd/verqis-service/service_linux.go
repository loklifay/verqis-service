package main

import (
	"verqis-service/internal/rpc"
	"verqis-service/internal/tunnel"
)

// registerPlatform adds no updates on Linux, which the package manager does: a
// client asking hears that the method is unknown.
func registerPlatform(server *rpc.Server, controller *tunnel.Manager) (background func()) {
	registerAppTraffic(server)
	return registerDpi(server, controller)
}
