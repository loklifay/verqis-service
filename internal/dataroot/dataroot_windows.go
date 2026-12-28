// Package dataroot names the directory the service keeps its state in, closed to
// everyone but the service.
package dataroot

import "verqis-service/internal/winsvc"

// Root is `Data` under the product's directory in ProgramData.
func Root() (string, error) { return winsvc.DataRoot() }
