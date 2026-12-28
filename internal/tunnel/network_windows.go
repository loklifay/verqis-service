package tunnel

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"verqis-service/internal/logging"
	"verqis-service/internal/netstate"
)

// resolverKeys are where Windows keeps each adapter's resolvers: a change of
// them moves no route and no address, so neither callback hears it.
var resolverKeys = []string{
	`SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`,
	`SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces`,
}

// subscribeToNetwork hears addresses, routes, the interfaces' parameters, the
// adapters' resolvers and which adapters reach the internet, as each can change
// without the others. The callbacks stay registered until the returned stop.
func subscribeToNetwork(notify, _ func()) (func(), error) {
	addresses, err := winipcfg.RegisterUnicastAddressChangeCallback(
		func(winipcfg.MibNotificationType, *winipcfg.MibUnicastIPAddressRow) {
			notify()
		},
	)
	if err != nil {
		return nil, err
	}
	routes, err := winipcfg.RegisterRouteChangeCallback(
		func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) { notify() },
	)
	if err != nil {
		_ = addresses.Unregister()
		return nil, err
	}
	interfaces, err := winipcfg.RegisterInterfaceChangeCallback(
		func(kind winipcfg.MibNotificationType, _ *winipcfg.MibIPInterfaceRow) {
			if kind == winipcfg.MibParameterNotification {
				notify()
			}
		},
	)
	if err != nil {
		_ = addresses.Unregister()
		_ = routes.Unregister()
		return nil, err
	}
	// Apart from the routes and addresses, and each family apart from the
	// other: a key that will not open costs only its own resolvers, and only
	// until it opens again.
	var unwatch []func()
	for _, path := range resolverKeys {
		unwatch = append(unwatch, keepWatchingKeys(registry.LOCAL_MACHINE, []string{path}, notify, firstResubscribe, time.After))
	}
	unwatch = append(unwatch, netstate.WatchInternet(notify))
	return func() {
		for _, stop := range unwatch {
			stop()
		}
		if err := addresses.Unregister(); err != nil {
			logging.Printf("network watch: %v", err)
		}
		if err := routes.Unregister(); err != nil {
			logging.Printf("network watch: %v", err)
		}
		if err := interfaces.Unregister(); err != nil {
			logging.Printf("network watch: %v", err)
		}
	}, nil
}

// keepWatchingKeys is [watchKeys] that never gives up: a key not heard is tried
// again after a pause doubling from [first] to a minute, then [notify] is called.
func keepWatchingKeys(root registry.Key, paths []string, notify func(), first time.Duration,
	after func(time.Duration) <-chan time.Time,
) func() {
	stopped, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		defer logging.Recover("watching the adapters' resolvers")
		var pause time.Duration
		for {
			lost := make(chan error, 1)
			unwatch, err := watchKeys(root, paths, notify, func(err error) { lost <- err })
			if err == nil {
				if pause > 0 {
					logging.Printf("network watch: the adapters' resolvers under %s are heard again", paths)
					notify()
				}
				pause = 0
				select {
				case <-stopped:
					unwatch()
					return
				case err = <-lost:
					unwatch()
				}
			}
			if pause == 0 {
				logging.Printf("network watch: the adapters' resolvers under %s are not heard: %v", paths, err)
			}
			pause = min(max(2*pause, first), lastResubscribe)
			select {
			case <-stopped:
				return
			case <-after(pause):
			}
		}
	}()
	return func() {
		close(stopped)
		<-done
	}
}

// watchKeys calls [notify] after each change of a value or a subkey under
// [paths] of [root], until the stop it answers is called. [lost] is called once
// if the keys stop being heard before that.
func watchKeys(root registry.Key, paths []string, notify func(), lost func(error)) (func(), error) {
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	handles := []windows.Handle{stop}
	var keys []registry.Key
	release := func() {
		for _, key := range keys {
			_ = key.Close()
		}
		for _, handle := range handles {
			_ = windows.CloseHandle(handle)
		}
	}
	// The registration outlives the thread that made it: a goroutine moves
	// between threads, and one that exited would end it silently.
	const filter = windows.REG_NOTIFY_CHANGE_NAME | windows.REG_NOTIFY_CHANGE_LAST_SET |
		windows.REG_NOTIFY_THREAD_AGNOSTIC
	arm := func(index int) error {
		return windows.RegNotifyChangeKeyValue(windows.Handle(keys[index]), true, filter, handles[index+1], true)
	}
	for _, path := range paths {
		key, err := registry.OpenKey(root, path, registry.NOTIFY)
		if err != nil {
			release()
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		keys = append(keys, key)
		event, err := windows.CreateEvent(nil, 0, 0, nil)
		if err != nil {
			release()
			return nil, err
		}
		handles = append(handles, event)
		if err := arm(len(keys) - 1); err != nil {
			release()
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			signalled, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
			if err != nil {
				lost(err)
				return
			}
			index := int(signalled - windows.WAIT_OBJECT_0)
			if index == 0 {
				return
			}
			if err := arm(index - 1); err != nil {
				lost(err)
				return
			}
			notify()
		}
	}()
	return func() {
		_ = windows.SetEvent(stop)
		<-done
		release()
	}, nil
}
