package main

import (
	"time"

	"verqis-service/internal/crashes"
	"verqis-service/internal/dataroot"
	"verqis-service/internal/logging"
	"verqis-service/internal/rpc"
)

const (
	crashWindow  = 30 * 24 * time.Hour
	crashesKept  = 20
	installsKept = 3
)

func crashReport() rpc.DiagnosticsCrashes {
	root, err := dataroot.Root()
	if err != nil {
		logging.Printf("diagnostics: the crash files are not where they live: %v", err)
	}
	return crashReportOf(root, installLogDirectory(), crashes.ProgramCrashes(time.Now().Add(-crashWindow), crashesKept))
}

// crashReportOf reads crash.log and stacks.log in [root] and the Burn logs in
// [installs], either empty where there is none. Nil [programs] is a system that
// keeps no record of them.
func crashReportOf(root, installs string, programs []crashes.ProgramCrash) rpc.DiagnosticsCrashes {
	var report rpc.DiagnosticsCrashes
	if programs != nil {
		report.Programs = []rpc.DiagnosticsProgramCrash{}
	}
	for _, crash := range programs {
		report.Programs = append(report.Programs, rpc.DiagnosticsProgramCrash{
			AtMillis: crash.At.UnixMilli(), Kind: crash.Kind, Program: crash.Program, Version: crash.Version,
			Module: crash.Module, Exception: crash.Exception, Offset: crash.Offset,
		})
	}
	if root != "" {
		panics := crashes.ReadPanics(root)
		report.Panics = rpc.DiagnosticsPanics{
			Count: panics.Count, LastMillis: unixMillis(panics.Last), Kind: panics.Kind, Function: panics.Function,
		}
		stacks := crashes.ReadStacks(root)
		report.Stacks = rpc.DiagnosticsStacks{Count: stacks.Count, LastMillis: unixMillis(stacks.Last)}
	}
	if installs != "" {
		report.Installs = []rpc.DiagnosticsInstall{}
		for _, install := range crashes.ReadInstalls(installs, installsKept) {
			report.Installs = append(report.Installs, rpc.DiagnosticsInstall{
				StartedMillis: install.Started.UnixMilli(), Version: install.Version, Action: install.Action,
				Result: install.Result, Exit: install.Exit, FailedPackage: install.FailedPackage,
				Error: install.Error, Restart: install.Restart,
			})
		}
	}
	return report
}

func unixMillis(moment time.Time) int64 {
	if moment.IsZero() {
		return 0
	}
	return moment.UnixMilli()
}
