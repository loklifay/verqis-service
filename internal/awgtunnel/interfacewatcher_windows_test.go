package awgtunnel

import (
	"testing"

	"golang.org/x/sys/windows"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"
)

// A callback the library queued before the subscription came off still runs,
// while Unregister holds the registration mutex a setup would wait on.
func TestAnInterfaceHeardAsTheWatcherGoesSetsNothingUp(t *testing.T) {
	watcher := &interfaceWatcher{errors: make(chan interfaceWatcherError, 2)}
	watcher.changed(winipcfg.MibAddInstance, &winipcfg.MibIPInterfaceRow{Family: windows.AF_INET})

	watcher.Destroy()
	watcher.changed(winipcfg.MibAddInstance, &winipcfg.MibIPInterfaceRow{Family: windows.AF_INET6})

	if len(watcher.storedEvents) != 0 {
		t.Errorf("a watcher going away kept %d events to set up", len(watcher.storedEvents))
	}
	if err := watcher.retake(&conf.Config{}); err != nil || watcher.conf != nil {
		t.Errorf("a watcher going away took a config: %v", err)
	}
}
