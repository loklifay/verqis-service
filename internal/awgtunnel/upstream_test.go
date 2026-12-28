package awgtunnel

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// copied are the upstream files this package and its firewall were taken
// from, as they were in amneziawg-windows v3.1.20260814.
var copied = map[string]string{
	"addressconfig.go":       "a758741737ee2eaed35f3207a1eda0539a245ccf1fa66c3153e1d90554af6aec",
	"defaultroutemonitor.go": "b117d960af724cc5dfb1afe03acb0dcab8fff5fb4b03aed86156eed632a76e62",
	"deterministicguid.go":   "07a974370e78f7e27ceeb8fa6c3c8d8b56dea2aa514918f979b193b3b96e2a06",
	"interfacewatcher.go":    "b75ed809874cd5aabc73c6fff102475e12ec4c657f07ef652827c9a8e29eb022",
	"ipcpermissions.go":      "deba3351f9380b9f914434e0c241bbff1d2102a008826f435f05e69512013420",
	"scriptrunner.go":        "1ee1b4b4a8492feead18b02fafc290e8811695030c609187af7bd4be57d4a2e4",
	"service.go":             "d9946413c810255046c35eee392caffee27d14758a7216d2f8579672a038ea30",

	"firewall/blocker.go":            "ddd1d467237b8f0355b97b1685bf1849ae1f6a9bdee23e1eb5edec0b1d44a85e",
	"firewall/helpers.go":            "bf62f6900727571e11e5116c57bcd555c579e0a7733c187a2eb105c07966e224",
	"firewall/mksyscall.go":          "927edbc5f5db0841acf64a6936b24e41124955e12d35fcafb8b22c58145e4023",
	"firewall/rules.go":              "cabcd19a58ca0fcf62ddec829e738544a3ad8697b399dc47e20e7b25d7c630c5",
	"firewall/syscall_windows.go":    "6527c3e5deb226cd4638f2f18829095a719040fb0d33a1c777c0230a2a1e45cc",
	"firewall/types_windows.go":      "444af9f6818b91f6d2f35829c181ba08b4f5a1b0e95debc9a2cfdd4264e38ede",
	"firewall/types_windows_32.go":   "4988bbc91b5767f304a1bc5ee2acd9a39f7bc358b07852cdb70986df08d6c1b5",
	"firewall/types_windows_64.go":   "fd59446df165ff80c1e168c890f824cfe9cfa23a24a732ed26d011f8f7be1ac0",
	"firewall/types_windows_test.go": "88504a5afc4c9284eab5858d0c471014170321d7afc6e1b9fc4012bd728827c9",
	"firewall/zsyscall_windows.go":   "244f6780b094a08b81720189c91b5dd79deff0be54df73483eaaeb308cb947e7",
}

func TestTheCopyFollowsTheRequiredAmneziaWGWindows(t *testing.T) {
	listed, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}",
		"github.com/amnezia-vpn/amneziawg-windows/v3").Output()
	if err != nil {
		t.Fatalf("the module is not in the cache: %v", err)
	}
	upstream := filepath.Join(strings.TrimSpace(string(listed)), "tunnel")
	for name, want := range copied {
		content, err := os.ReadFile(filepath.Join(upstream, filepath.FromSlash(name)))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		sum := sha256.Sum256(content)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("tunnel/%s changed upstream: carry the change into this copy and record %s", name, got)
		}
	}
}
