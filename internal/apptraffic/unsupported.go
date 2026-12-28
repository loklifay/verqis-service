//go:build !windows && !linux

package apptraffic

var (
	platformTrace tracer
	platformOpen  opener
	platformRules rules
)
