package zapret

import "runtime"

// nfqws2 of zapret2 v1.0.7 by GOARCH, as the release's sha256sum.txt names both.
// The binaries are static, so any glibc or musl runs them.
var nfqws2Builds = map[string]File{
	"amd64": {"zapret2-v1.0.7/binaries/linux-x86_64/nfqws2", "nfqws2",
		"4bb2634f0266bcc3cbe5988f4fc8c5e824649dd11edc418e71a415096c2505b0"},
	"arm64": {"zapret2-v1.0.7/binaries/linux-arm64/nfqws2", "nfqws2",
		"ca522241267acc290259bce7ef8c99a2f37c5665d63c9f37226f9d14b9805243"},
}

// Release is the archive the Windows service takes winws2 from, with the nfqws2
// of this machine's architecture.
var Release = releaseFor(runtime.GOARCH)

func releaseFor(arch string) Source {
	if build, found := nfqws2Builds[arch]; found {
		return releaseWith([]File{build})
	}
	return releaseWith(nil)
}

// ReleaseRuns is whether zapret2 builds nfqws2 for this architecture.
func ReleaseRuns(arch string) bool {
	_, found := nfqws2Builds[arch]
	return found
}

// Executable is the file a run starts.
const Executable = "nfqws2"

// Program names the run in the log.
const Program = "nfqws2"

// HostTarget is what this service writes its runs for.
const HostTarget = Nfqws2

const optionFile = "nfqws2.conf"
