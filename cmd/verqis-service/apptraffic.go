package main

import (
	"encoding/json"
	"net"

	"verqis-service/internal/apptraffic"
	"verqis-service/internal/rpc"
	"verqis-service/internal/tunnel"
)

// appTraffic is stopped beside the session: an ETW session and a cgroup
// program both outlive the process that started them.
var appTraffic = apptraffic.NewMonitor(ownProgram)

// stop closes the listener first: a client arriving during the teardown is
// turned away rather than refused call by call.
func stop(controller *tunnel.Manager, listener net.Listener, plan stopPlan) {
	_ = listener.Close()
	inTime(plan, func() {
		appTraffic.Close()
		plan.stageDone()
		shutdown(controller, plan)
	})
}

// Not elevated, like the list of running programs: any interactive user sees
// those already.
func registerAppTraffic(server *rpc.Server) {
	server.Handle(rpc.MethodAppTraffic, func(*rpc.Conn, json.RawMessage) (any, error) {
		reading, err := appTraffic.Read()
		if err != nil {
			return nil, rpc.ErrAppTraffic
		}
		programs := make([]rpc.AppTrafficProgram, 0, len(reading.Programs))
		for _, program := range reading.Programs {
			programs = append(programs, rpc.AppTrafficProgram{
				Path:      program.Path,
				Name:      program.Name,
				Received:  program.Received,
				Sent:      program.Sent,
				Sandboxed: program.Sandboxed,
			})
		}
		return rpc.AppTrafficResult{
			SinceMillis:     reading.Since.UnixMilli(),
			Programs:        programs,
			SampledAtMillis: sampledAtMillis(reading.Taken),
		}, nil
	})
}
