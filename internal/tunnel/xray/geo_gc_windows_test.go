package xray

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
)

// geoDocument routes a country by the downloaded tables, as a session with a
// country rule does.
func geoDocument(port int) []byte {
	return fmt.Appendf(nil, `{
	  "log": {"loglevel": "none"},
	  "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": %d}],
	  "outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}],
	  "routing": {"rules": [{"type": "field", "ip": ["geoip:ru"], "outboundTag": "block"}]}
	}`, port)
}

// The forced collection at every start and reload, measured against the same
// start without it, on tables named by VERQIS_GEO_DIR.
func BenchmarkACoreStartWithItsForcedCollection(b *testing.B) {
	directory := os.Getenv("VERQIS_GEO_DIR")
	if directory == "" {
		b.Skip("VERQIS_GEO_DIR names no geo tables")
	}
	b.Setenv(assetLocation, directory)
	for _, forced := range []bool{false, true} {
		b.Run(fmt.Sprintf("forced=%v", forced), func(b *testing.B) {
			port := freePort(b)
			var stats debug.GCStats
			debug.ReadGCStats(&stats)
			pausedBefore := stats.PauseTotal
			b.ResetTimer()
			for range b.N {
				if forced {
					runtime.GC()
				}
				instance, err := core.StartInstance("json", geoDocument(port))
				if err != nil {
					b.Fatalf("the core did not start: %v", err)
				}
				_ = instance.Close()
			}
			b.StopTimer()
			debug.ReadGCStats(&stats)
			var memory runtime.MemStats
			runtime.ReadMemStats(&memory)
			b.ReportMetric(float64((stats.PauseTotal-pausedBefore)/time.Microsecond)/float64(b.N), "pause-µs/op")
			b.ReportMetric(float64(memory.HeapAlloc>>20), "heap-MiB")
		})
	}
}
