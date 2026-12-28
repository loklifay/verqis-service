package zapret

// Release carries the four binaries as the release's sha256sum.txt names them.
var Release = releaseWith([]File{
	{"zapret2-v1.0.7/binaries/windows-x86_64/winws2.exe", "winws2.exe",
		"9f25492575ff7c3f9e0d6211daac85704c309a0ca695423f0276d9ebde3156aa"},
	{"zapret2-v1.0.7/binaries/windows-x86_64/cygwin1.dll", "cygwin1.dll",
		"103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b"},
	{"zapret2-v1.0.7/binaries/windows-x86_64/WinDivert.dll", "WinDivert.dll",
		"16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0"},
	{"zapret2-v1.0.7/binaries/windows-x86_64/WinDivert64.sys", "WinDivert64.sys",
		"8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"},
})

// ReleaseRuns is whether this machine can run the release: WinDivert is signed
// for x64 alone, and an arm64 driver needs test signing.
func ReleaseRuns(arch string) bool { return arch == "amd64" }

// Executable is the file a run starts.
const Executable = "winws2.exe"

// Program names the run in the log.
const Program = "winws2"

// HostTarget is what this service writes its runs for.
const HostTarget = Winws2

const optionFile = "winws2.conf"
