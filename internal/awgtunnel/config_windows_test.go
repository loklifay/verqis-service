package awgtunnel

import (
	"fmt"
	"testing"
)

func wgQuickSized(mtuLine string) string {
	return fmt.Sprintf(`[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.8.1.2/32
%s
[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.7:51820
`, mtuLine)
}

// Zero is what turns on the sizing by the uplink in the default route monitor.
func TestAConfigWithoutAnMTUIsSizedByTheUplink(t *testing.T) {
	for name, test := range map[string]struct {
		line string
		want uint16
	}{
		"no line":          {"", 0},
		"a comment":        {"# MTU = 1280", 0},
		"1420 named":       {"MTU = 1420", 1420},
		"another spelling": {"mtu=1280", 1280},
	} {
		t.Run(name, func(t *testing.T) {
			config, err := FromWgQuick(wgQuickSized(test.line), "verqis")
			if err != nil {
				t.Fatal(err)
			}
			if config.Interface.MTU != test.want {
				t.Errorf("MTU = %d, want %d", config.Interface.MTU, test.want)
			}
		})
	}
}
