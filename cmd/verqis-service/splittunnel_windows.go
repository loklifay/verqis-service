package main

import (
	"encoding/json"
	"fmt"

	"verqis-service/internal/rpc"
)

// splitTunnel asks the running service, which owns the driver, over the pipe.
// This process only contributes its elevated token.
func splitTunnel(action string) error {
	switch action {
	case "install":
		return askElevated(rpc.MethodSplitTunnelInstall, helperAnswerTimeout, "the driver was not installed")
	case "uninstall":
		return askElevated(rpc.MethodSplitTunnelUninstall, helperAnswerTimeout, "the driver was not uninstalled")
	case "take", "take-manual":
		params, err := json.Marshal(rpc.SplitTunnelTakeParams{Manual: action == "take-manual"})
		if err != nil {
			return err
		}
		return askElevatedWith(rpc.MethodSplitTunnelTake, params, takeoverTimeout, "the driver was not taken")
	case "return":
		return askElevated(rpc.MethodSplitTunnelReturn, takeoverTimeout, "the original client was not started")
	default:
		return fmt.Errorf("split-tunnel takes install, uninstall, take, take-manual or return, not %q", action)
	}
}
