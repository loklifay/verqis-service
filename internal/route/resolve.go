package route

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"verqis-service/internal/logging"
	"verqis.local/netkit/serverdns"
)

// resolveTimeout bounds a lookup on the start path, which the client waits on.
const resolveTimeout = 5 * time.Second

// encryptedBudget leaves room for a second round of encrypted resolvers before
// the network's own is asked.
const encryptedBudget = 12 * time.Second

// ResolveServer asks encrypted resolvers for the server's name past any tunnel, [named] first. The network's own is
// asked only when none answered, as it could name any address. An answer of [ResolveServerAhead] is taken once.
func ResolveServer(ctx context.Context, host string, named []string) ([]netip.Addr, error) {
	if found := ahead.take(host, named); len(found) > 0 {
		return found, nil
	}
	found, _, err := resolveEncryptedFirst(ctx, host, named, "server name")
	return found, err
}

// ResolveServerAhead is [ResolveServer] whose answer the session started next takes.
func ResolveServerAhead(ctx context.Context, host string, named []string) ([]netip.Addr, error) {
	found, ways, err := resolveEncryptedFirst(ctx, host, named, "server name")
	if err == nil && ways != nil {
		ahead.keep(host, named, found, ways)
	}
	return found, err
}

// aheadLasts covers the client's choice among the addresses before its start.
const aheadLasts = 10 * time.Second

// answerAhead is the last encrypted answer of [ResolveServerAhead], for one use by
// the same question under the same default routes. The network's own answer is not kept.
type answerAhead struct {
	read func() (v4, v6 Gateway)

	mutex  sync.Mutex
	host   string
	named  []string
	found  []netip.Addr
	v4, v6 Gateway
	until  time.Time
}

var ahead = &answerAhead{read: defaultWays}

func (a *answerAhead) keep(host string, named []string, found []netip.Addr, ways *uplinks) {
	v4, v6 := ways.get()
	a.mutex.Lock()
	defer a.mutex.Unlock()
	a.host, a.named, a.found = host, slices.Clone(named), slices.Clone(found)
	a.v4, a.v6, a.until = v4, v6, time.Now().Add(aheadLasts)
}

func (a *answerAhead) take(host string, named []string) []netip.Addr {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	if len(a.found) == 0 || host != a.host || !slices.Equal(named, a.named) {
		return nil
	}
	found := a.found
	a.found = nil
	if !time.Now().Before(a.until) {
		return nil
	}
	v4, v6 := a.read()
	if !v4.Found() && !v6.Found() || !sameWay(v4, a.v4) || !sameWay(v6, a.v6) {
		return nil
	}
	return found
}

func sameWay(a, b Gateway) bool { return a.LUID == b.LUID && a.NextHop == b.NextHop }

// ResolveEndpoint is [ResolveServer] for a name the service dials on a
// client's behalf past any tunnel, with the built-in resolvers alone.
func ResolveEndpoint(ctx context.Context, host string) ([]netip.Addr, error) {
	found, _, err := resolveEncryptedFirst(ctx, host, nil, "endpoint name")
	return found, err
}

// resolveEncryptedFirst names what it resolves by [subject] in the log. The ways
// it asked by come with an encrypted answer alone.
func resolveEncryptedFirst(
	ctx context.Context, host string, named []string, subject string,
) ([]netip.Addr, *uplinks, error) {
	if address, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		return []netip.Addr{address.Unmap()}, nil, nil
	}
	upstreams, unreadable := serverdns.Upstreams(named)
	if unreadable != nil {
		logging.Printf("%s: a named resolver is not an address and is skipped", subject)
	}
	ways := &uplinks{read: defaultWays}
	resolver := &serverdns.Resolver{Upstreams: upstreams, Dial: ways.dial, Families: ways.families}
	encrypted, cancel := context.WithTimeout(ctx, encryptedBudget)
	answer, err := resolver.Lookup(encrypted, host)
	cancel()
	if err != nil {
		logging.Printf("%s: no encrypted resolver answered; asking the network", subject)
		found, err := ResolveHost(ctx, host)
		return found, nil, err
	}
	v4, v6 := ways.get()
	found, err := orderedBy(answer.Addresses, v4, v6)
	return found, ways, err
}

// uplinks is the default route of each family one lookup dials its resolvers
// by: read for the first dial and shared by the rest, both families and every
// resolver, until a dial fails, which is how a network change shows.
type uplinks struct {
	read func() (v4, v6 Gateway)

	mutex  sync.Mutex
	known  bool
	v4, v6 Gateway
}

func (u *uplinks) get() (v4, v6 Gateway) {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	if !u.known {
		u.v4, u.v6 = u.read()
		u.known = true
	}
	return u.v4, u.v6
}

// families reads a family without a default route as one the machine cannot reach.
// Neither route is no word on either, as in [orderedBy].
func (u *uplinks) families() serverdns.Families {
	v4, v6 := u.get()
	return serverdns.Families{IPv4: v4.Found(), IPv6: v6.Found()}
}

// index is the interface [address] leaves by, zero for no binding.
func (u *uplinks) index(address netip.Addr) uint32 {
	v4, v6 := u.get()
	if address.Is4() {
		return v4.Index
	}
	return v6.Index
}

func (u *uplinks) failed() {
	u.mutex.Lock()
	u.known = false
	u.mutex.Unlock()
}

func (u *uplinks) dial(ctx context.Context, network string, address netip.AddrPort) (net.Conn, error) {
	dialer := net.Dialer{Control: BindControl(u.index(address.Addr()))}
	connection, err := dialer.DialContext(ctx, network, address.String())
	if err != nil {
		u.failed()
	}
	return connection, err
}

// defaultWays reads the default routes alone, without what [PhysicalInterface] gathers besides.
// Zero where a family has none.
func defaultWays() (v4, v6 Gateway) {
	rankedV4, rankedV6, errV4, errV6 := bothDefaultGateways(0)
	if errV4 == nil && len(rankedV4) > 0 {
		v4 = rankedV4[0]
	}
	if errV6 == nil && len(rankedV6) > 0 {
		v6 = rankedV6[0]
	}
	return v4, v6
}

// ownResolver asks from this process. The system resolver asks from the DNS
// client service, which a strict kill switch with no tunnel blocks, while this
// process is let through.
var ownResolver = &net.Resolver{PreferGo: true}

// ResolveHost turns the server host of a config into its addresses, those of a
// family the machine has a way out for first. Each resolver is asked for at most
// [resolveTimeout] and never past [ctx].
func ResolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	// Unmapped: a `::ffff:` IPv4 address answers Is4 false and would be taken for IPv6.
	if address, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		return []netip.Addr{address.Unmap()}, nil
	}
	found, err := lookup(ctx, net.DefaultResolver, host)
	if err != nil {
		found, err = lookup(ctx, ownResolver, host)
	}
	if err != nil {
		// The error drops the name, which the resolver quotes and the log must not carry.
		var failure *net.DNSError
		if errors.As(err, &failure) && failure.Err != "" {
			return nil, errors.New("the host does not resolve: " + failure.Err)
		}
		return nil, errors.New("the host does not resolve")
	}
	return ordered(found)
}

func ordered(found []netip.Addr) ([]netip.Addr, error) {
	v4, v6 := defaultWays()
	return orderedBy(found, v4, v6)
}

// orderedBy reads two missing families as no word on either: both rank alike.
func orderedBy(found []netip.Addr, v4, v6 Gateway) ([]netip.Addr, error) {
	if ordered := preferred(found, v4.Found(), v6.Found()); len(ordered) > 0 {
		return ordered, nil
	}
	return nil, errors.New("the host resolved to no usable address")
}

func lookup(ctx context.Context, resolver *net.Resolver, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	return resolver.LookupNetIP(ctx, "ip", host)
}

// preferred puts the addresses of a family that leaves the machine ahead of the rest, IPv4 first
// within each part as the original prefers, and drops repeats. A session takes the first,
// so this is where the family is chosen.
func preferred(found []netip.Addr, v4, v6 bool) []netip.Addr {
	var out, rest []netip.Addr
	for _, address := range found {
		address = address.Unmap()
		if slices.Contains(out, address) || slices.Contains(rest, address) {
			continue
		}
		if address.Is4() && v4 || address.Is6() && v6 {
			out = append(out, address)
		} else {
			rest = append(rest, address)
		}
	}
	ipv4First := func(left, right netip.Addr) int {
		return cmp.Compare(familyRank(left), familyRank(right))
	}
	slices.SortStableFunc(out, ipv4First)
	slices.SortStableFunc(rest, ipv4First)
	return append(out, rest...)
}

func familyRank(address netip.Addr) int {
	if address.Is4() {
		return 0
	}
	return 1
}
