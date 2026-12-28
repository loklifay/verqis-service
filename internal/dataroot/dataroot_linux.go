// Package dataroot names the directory the service keeps its state in, closed to
// everyone but the service.
package dataroot

// Directory is where systemd's StateDirectory puts it, owned by root alone.
const Directory = "/var/lib/verqis"

func Root() (string, error) { return Directory, nil }
