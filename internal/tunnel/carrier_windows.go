package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/services"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"verqis-service/internal/awgtunnel"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"
	"verqis-service/internal/tunnel/xray"
	"verqis-service/internal/winsvc"
)

// serviceCarrier raises the tunnel as a service of its own: `tunnel.Run` is
// `svc.Run`, which a process calls once, and the manager has.
type serviceCarrier struct {
	executable  string
	serviceName string

	// mutex keeps [prepare] off the lookup of the previous session.
	mutex      sync.Mutex
	configPath string
	config     *wgConfig

	// entry is raised by the tunnel service itself: its firewall and watcher pin only its own sockets.
	entry *Entry

	// sizes are of a session inside [entry], one going straight is sized by the tunnel service itself.
	sizes sizes
	// guessed is a session inside [entry] sized while its uplink would not read.
	guessed bool

	// sealed is what the file holds for [entry], put back by a failed move.
	sealed []byte

	// opened raises the tunnel service without its block.
	opened bool

	// save and ask stand in for the file and the tunnel service in a test.
	save func(config *wgConfig) error
	ask  func(operation string, within time.Duration) error
}

func newCarrier(executable string) (carrier, error) {
	name, err := services.ServiceNameOfTunnel(Name)
	if err != nil {
		return nil, err
	}
	return &serviceCarrier{
		executable:  executable,
		serviceName: name,
		save:        func(config *wgConfig) error { return config.Save(true) },
		ask:         askTunnelService,
	}, nil
}

// prepare writes the config the tunnel service reads, encrypted for the machine.
func (s *serviceCarrier) prepare(config *wgConfig, entry *Entry) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.config, s.entry, s.sizes = config, entry, sizes{}
	straight, err := (*Entry)(nil).seal(hopSizes{})
	if err != nil {
		return err
	}
	s.sealed = straight
	if err := config.Save(true); err != nil {
		return err
	}
	path, err := config.Path()
	if err != nil {
		return err
	}
	s.configPath = path
	return nil
}

// resolve puts the server's address into the config, so the tunnel service finds
// a literal. [create] writes it.
func (s *serviceCarrier) resolve(ctx context.Context, named []string) error {
	s.mutex.Lock()
	config, entry := s.config, s.entry
	s.mutex.Unlock()
	if config == nil {
		return ErrStartFailed
	}
	return resolveSession(ctx, config, entry, named)
}

func (s *serviceCarrier) sealEntry() error {
	sealed, err := s.entry.seal(s.sizes.hops)
	if err != nil {
		return err
	}
	if err := newConfigStore(entryPathOf(s.configPath)).Save(sealed); err != nil {
		return err
	}
	s.sealed = sealed
	return nil
}

// sizesFor is [sizesOf] for a session inside [entry], zero for one going straight.
func sizesFor(config *wgConfig, entry *Entry) (sizes, bool) {
	if entry == nil {
		return sizes{}, true
	}
	return sizesOf(config, entry, ownAdapter())
}

// ownAdapter is the tunnel's adapter whose routes are no uplink: this session's,
// or that of the session it rises beside. Zero with neither up.
func ownAdapter() uint64 {
	for _, name := range []string{Name, xray.AdapterName} {
		if adapter, err := route.Find(name, 0); err == nil {
			return adapter.LUID()
		}
	}
	return 0
}

// sizedTo is [config] as the tunnel service reads it: a size in it keeps the
// service from sizing the adapter by the uplink, zero leaves that to it.
func sizedTo(config *wgConfig, session int) *wgConfig {
	if session == 0 {
		return config
	}
	return withMTU(config, uint16(session))
}

// takes keeps the adapter for a session through the same first hop, or through
// another raised beside it, or going straight.
func (s *serviceCarrier) takes(next *wgConfig, entry *Entry) (bool, bool) {
	if !sameEntry(s.entry, entry) {
		return true, true
	}
	// The running one, whose server is resolved.
	fitted, _ := sizesFor(next, s.entry)
	return true, fitted.hops != s.sizes.hops
}

// enter seals [entry], nil for the way straight, over the file the tunnel
// service reads and asks it to move. Going back seals the running one again.
func (s *serviceCarrier) enter(next *wgConfig, entry *Entry) (func(bool), error) {
	fitted, _ := sizesFor(next, entry)
	sealed, err := entry.seal(fitted.hops)
	if err != nil {
		return nil, err
	}
	store := newConfigStore(entryPathOf(s.configPath))
	running := s.sealed
	if err := store.Save(sealed); err != nil {
		return nil, err
	}
	if err := moveEntry(); err != nil {
		if back := store.Save(running); back != nil {
			logging.Printf("the first hop's file holds the one that did not rise: %v", back)
		}
		return nil, err
	}
	return func(kept bool) {
		if kept {
			s.entry, s.sealed, s.sizes.hops = entry, sealed, fitted.hops
			return
		}
		if err := store.Save(running); err != nil {
			logging.Printf("the first hop could not be sealed back: %v", err)
			return
		}
		if err := moveEntry(); err != nil {
			logging.Printf("the tunnel service stays on the other first hop: %v", err)
		}
	}, nil
}

func (s *serviceCarrier) current() *wgConfig { return s.config }

// reshape writes [next] over the file and has the running tunnel service take
// it: the size, its filters and its watcher's monitors follow the file, and a
// family the adapter regains is laid from it.
func (s *serviceCarrier) reshape(next *wgConfig, entry *Entry) error {
	fitted, measured := sizesFor(next, entry)
	adapter, err := route.Find(Name, adapterWait)
	if err != nil {
		return err
	}
	running := s.config
	addresses, resolvers := addressingOf(next)
	if err := adapter.Readdress(nil, addresses, resolvers); err != nil {
		return errors.Join(err, s.putBack(adapter, running))
	}
	if err := s.hand(next, fitted.session); err != nil {
		return errors.Join(err, s.putBack(adapter, running))
	}
	s.config, s.sizes.session, s.guessed = next, fitted.session, !measured
	return nil
}

// hand writes [config] at [session] over the file and has the running tunnel
// service take it, which leaves the peer alone.
func (s *serviceCarrier) hand(config *wgConfig, session int) error {
	if err := s.save(sizedTo(config, session)); err != nil {
		return err
	}
	return s.ask(awgtunnel.ConfigOperation, configTakeTimeout)
}

// handOrBack is [serviceCarrier.hand] with the running config handed back where
// the service refuses, answering [errNotPutBack] where that fails too.
func (s *serviceCarrier) handOrBack(config *wgConfig, session int) error {
	if err := s.save(sizedTo(config, session)); err != nil {
		return err
	}
	err := s.ask(awgtunnel.ConfigOperation, configTakeTimeout)
	if err == nil {
		return nil
	}
	if back := s.hand(s.config, s.sizes.session); back != nil {
		return errors.Join(err, fmt.Errorf("%w: size: %w", errNotPutBack, back))
	}
	return err
}

func (s *serviceCarrier) resize(mtu uint16) (bool, error) {
	if s.config == nil {
		return false, nil
	}
	next := withMTU(s.config, mtu)
	fitted, measured := sizesFor(next, s.entry)
	if fitted.hops != s.sizes.hops {
		return false, nil
	}
	if err := s.handOrBack(next, fitted.session); err != nil {
		return false, err
	}
	s.config, s.sizes, s.guessed = next, fitted, !measured
	return true, nil
}

func (s *serviceCarrier) sizeGuessed() bool { return s.guessed }

// putBack lays [running] on the adapter and in the tunnel service again,
// answering [errNotPutBack] where any of it stays the other server's.
func (s *serviceCarrier) putBack(adapter *route.Adapter, running *wgConfig) error {
	var failures []error
	addresses, resolvers := addressingOf(running)
	if err := adapter.Readdress(nil, addresses, resolvers); err != nil {
		failures = append(failures, fmt.Errorf("addresses: %w", err))
	}
	if err := s.hand(running, s.sizes.session); err != nil {
		failures = append(failures, fmt.Errorf("file, filters and size: %w", err))
	}
	if len(failures) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %w", errNotPutBack, errors.Join(failures...))
}

// configTakeTimeout covers one WFP transaction and the watcher's monitors.
const configTakeTimeout = 10 * time.Second

// serviceRoutes are the routes the tunnel service lays from the config: none
// under `Table = off`, and none of a family the adapter has no address in.
func serviceRoutes(config *wgConfig) []netip.Prefix {
	if config.Interface.TableOff {
		return nil
	}
	addresses, _ := addressingOf(config)
	var routes []netip.Prefix
	for _, peer := range config.Peers {
		for _, allowed := range peer.AllowedIPs {
			ip, ok := netip.AddrFromSlice(allowed.IP)
			if !ok {
				continue
			}
			prefix := netip.PrefixFrom(ip.Unmap(), int(allowed.Cidr)).Masked()
			addressed := slices.ContainsFunc(addresses, func(address netip.Prefix) bool {
				return address.Addr().Is4() == prefix.Addr().Is4()
			})
			if addressed && !slices.Contains(routes, prefix) {
				routes = append(routes, prefix)
			}
		}
	}
	return routes
}

func addressingOf(config *wgConfig) ([]netip.Prefix, []netip.Addr) {
	var addresses []netip.Prefix
	for _, address := range config.Interface.Addresses {
		if ip, ok := netip.AddrFromSlice(address.IP); ok {
			addresses = append(addresses, netip.PrefixFrom(ip.Unmap(), int(address.Cidr)))
		}
	}
	return addresses, resolversOf(config)
}

func (s *serviceCarrier) raiseOpen(open bool) { s.opened = open }

// followUplink sizes a session inside a first hop again, which the tunnel service
// does by itself for one going straight. A hop of another size takes a restart.
func (s *serviceCarrier) followUplink() (bool, error) {
	if s.entry == nil || s.config.Interface.MTU != 0 {
		return false, nil
	}
	fitted, measured := sizesFor(s.config, s.entry)
	if !measured {
		return false, errUplinkUnread
	}
	if fitted.hops != s.sizes.hops {
		return true, nil
	}
	if fitted != s.sizes {
		if err := s.handOrBack(s.config, fitted.session); err != nil {
			return false, err
		}
		logging.Printf("the uplink moved the tunnel from %d to %d", s.sizes.session, fitted.session)
	}
	s.sizes, s.guessed = fitted, false
	return false, nil
}

func (s *serviceCarrier) open() error {
	return askTunnelService(awgtunnel.OpenOperation, configTakeTimeout)
}

func (s *serviceCarrier) restrict() error {
	return askTunnelService(awgtunnel.ConfigOperation, configTakeTimeout)
}

// create writes what [resolve] found, which a session no longer wanted never
// reaches: its controller checks under the same lock first.
func (s *serviceCarrier) create() error {
	fitted, measured := sizesFor(s.config, s.entry)
	s.sizes, s.guessed = fitted, !measured
	if s.entry != nil {
		if err := s.sealEntry(); err != nil {
			return err
		}
	}
	if err := sizedTo(s.config, s.sizes.session).Save(true); err != nil {
		return err
	}
	arguments := []string{"tunnel", s.configPath}
	if s.opened {
		arguments = append(arguments, awgtunnel.OpenFlag)
	}
	if s.entry != nil {
		arguments = append(arguments, entryPathOf(s.configPath))
	}
	return winsvc.CreateAndStart(
		s.serviceName,
		"Verqis tunnel",
		s.executable,
		arguments,
		[]string{"Nsi", "TcpIp"},
	)
}

// remove also takes the sealed entry away, one a crash left behind too.
func (s *serviceCarrier) remove() error {
	err := winsvc.StopAndDelete(s.serviceName)
	_ = conf.DeleteName(Name)
	s.mutex.Lock()
	s.entry = nil
	s.mutex.Unlock()
	path, pathErr := (&wgConfig{Name: Name}).Path()
	if pathErr == nil {
		if cleared := newConfigStore(entryPathOf(path)).Clear(); cleared != nil {
			logging.Printf("the first hop's file stays: %v", cleared)
		}
	}
	return err
}

// One SCM handle per session.
func (s *serviceCarrier) watch() carrierWatch {
	return &serviceWatch{watcher: winsvc.Watch(s.serviceName)}
}

type serviceWatch struct {
	watcher *winsvc.Watcher
}

func (w *serviceWatch) phase() (carrierPhase, error) {
	status, err := w.watcher.Status()
	if err != nil {
		return phaseUnknown, err
	}
	switch status.State {
	case svc.StartPending:
		return phaseStarting, nil
	case svc.Running:
		return phaseRunning, nil
	default:
		return phaseEnded, exitReason(status)
	}
}

func (w *serviceWatch) close() { w.watcher.Close() }

// exitReason maps the tunnel service's exit code, the full reason goes to the log.
func exitReason(status svc.Status) error {
	specific := services.Error(status.ServiceSpecificExitCode)
	var cause error
	if status.ServiceSpecificExitCode != 0 {
		logging.Printf("the tunnel service stopped: %s", specific.Error())
		cause = EngineExit(status.ServiceSpecificExitCode)
	} else {
		logging.Printf("the tunnel service stopped with code %d", status.Win32ExitCode)
		if status.Win32ExitCode != 0 {
			cause = syscall.Errno(status.Win32ExitCode)
		}
	}
	if specific == services.ErrorCreateWintun || errors.Is(cause, windows.ERROR_ACCESS_DISABLED_BY_POLICY) {
		return failedAt(StageEngineExited, adapterRefusal(cause), cause)
	}
	return failedAt(StageEngineExited, ErrStartFailed, cause)
}
