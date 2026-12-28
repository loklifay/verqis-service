package tunnel

import (
	"errors"
	"syscall"
)

// FailedStage is how far a failed session got, a word the diagnostics carry
// where the error itself, which may name an address, cannot go.
type FailedStage string

const (
	StageConfig FailedStage = "config"
	StageEngine FailedStage = "engine"

	// StageEngineExited is an engine that stopped on its own.
	StageEngineExited FailedStage = "engine_exited"

	// StageEngineMissing is an engine whose state stopped being readable.
	StageEngineMissing FailedStage = "engine_missing"

	StageStartTimeout FailedStage = "start_timeout"

	// StageEngineSilent is a raised engine that stopped answering.
	StageEngineSilent FailedStage = "engine_silent"

	StagePanic FailedStage = "panic"
)

// EngineExit is the AmneziaWG tunnel service's own exit code, a number of its
// services.Error and not of the system.
type EngineExit uint32

func (e EngineExit) Error() string { return "the engine's own exit code" }

// FailureDetail is what of a failure is safe to keep: the stage and numbers,
// never text.
type FailureDetail struct {
	Stage FailedStage

	// SystemError is the OS error number under the failure, zero when none.
	SystemError uint32

	EngineExit uint32
}

type stagedFailure struct {
	reason error
	stage  FailedStage
	cause  error
}

// Error is the reason's, so a staged failure logs and answers as before.
func (f *stagedFailure) Error() string { return f.reason.Error() }

func (f *stagedFailure) Unwrap() error { return f.reason }

// failedAt marks [reason], the sentinel the client is answered with, with the
// stage it came from and the error under it, which may be nil.
func failedAt(stage FailedStage, reason, cause error) error {
	return &stagedFailure{reason: reason, stage: stage, cause: cause}
}

func FailureDetailOf(err error) FailureDetail {
	var staged *stagedFailure
	if !errors.As(err, &staged) {
		return FailureDetail{}
	}
	detail := FailureDetail{Stage: staged.stage}
	if staged.cause == nil {
		return detail
	}
	var system syscall.Errno
	if errors.As(staged.cause, &system) {
		detail.SystemError = uint32(system)
	}
	var exit EngineExit
	if errors.As(staged.cause, &exit) {
		detail.EngineExit = uint32(exit)
	}
	return detail
}
