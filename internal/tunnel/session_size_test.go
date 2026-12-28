package tunnel

import (
	"errors"
	"net/netip"
	"testing"

	"verqis-service/internal/awgtunnel"
)

// underUplink has every uplink carry [mtu], or fail to be read with [err].
func underUplink(t *testing.T, mtu int, err error) *[]netip.Addr {
	t.Helper()
	previous := uplinkMTU
	t.Cleanup(func() { uplinkMTU = previous })
	var asked []netip.Addr
	uplinkMTU = func(towards netip.Addr, _ uint64) (int, error) {
		asked = append(asked, towards)
		return mtu, err
	}
	return &asked
}

// unsizedSession names no MTU, its server at [endpoint] with [junk] for S4.
func unsizedSession(t *testing.T, address, endpoint string, junk uint16) *wgConfig {
	t.Helper()
	config := wgQuick(t, address, plain, "1420", everywhere)
	config.Interface.MTU = 0
	config.Interface.TransportPacketJunkSize = junk
	config.Peers[0].Endpoint.Host = endpoint
	return config
}

func TestTheSizeLeavesRoomForThePacketsThatLeaveTheMachine(t *testing.T) {
	underUplink(t, 1400, nil)
	config := func(endpoint string, junk uint16) *wgConfig {
		return unsizedSession(t, "10.9.0.5/32", endpoint, junk)
	}
	for _, test := range []struct {
		name   string
		config *wgConfig
		entry  *Entry
		want   sizes
	}{
		{"an IPv4 server", config("203.0.113.7", 0), nil, sizes{session: 1340}},
		{"an IPv6 server", config("2001:db8::7", 0), nil, sizes{session: 1320}},
		{"an IPv6 server with junk", config("2001:db8::7", 12), nil, sizes{session: 1308}},
		{"a first hop with junk of its own", config("203.0.113.7", 0), &Entry{wireGuard: config("203.0.113.10", 32)},
			sizes{session: 1248, hops: hopSizes{1308}}},
		{"an XRay first hop", config("203.0.113.7", 12), &Entry{}, sizes{session: 1320}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got, measured := sizesOf(test.config, test.entry, 0); got != test.want || !measured {
				t.Errorf("got %+v, measured %v; want %+v", got, measured, test.want)
			}
		})
	}
}

// Each packet of the session travels whole inside one of the first hop's.
func TestASessionFitsInsideItsFirstHop(t *testing.T) {
	const v4, both = "10.9.0.5/32", "10.9.0.5/32, fd00::5/128"
	for _, test := range []struct {
		name                string
		address, exit       string
		junk                uint16
		uplink, named, size int
		want                sizes
	}{
		{"an IPv4 exit", v4, "203.0.113.7", 0, 1500, 0, 0, sizes{session: 1360, hops: hopSizes{1420}}},
		{"an IPv4 exit with junk", v4, "203.0.113.7", 32, 1500, 0, 0, sizes{session: 1328, hops: hopSizes{1420}}},
		{"an IPv6 exit with junk", v4, "2001:db8::7", 12, 1500, 0, 0, sizes{session: 1328, hops: hopSizes{1420}}},
		{"an exit known by name", v4, "exit.example", 12, 1500, 0, 0, sizes{session: 1328, hops: hopSizes{1420}}},
		{"an IPv6 address inside on a narrow uplink", both, "203.0.113.7", 12, 1400, 0, 0, sizes{session: 1280, hops: hopSizes{1352}}},
		{"an IPv6 address inside a session of 1280", both, "203.0.113.7", 12, 1500, 0, 1280, sizes{session: 1280, hops: hopSizes{1352}}},
		{"IPv4 alone in a session of 1280", v4, "203.0.113.7", 0, 1500, 0, 1280, sizes{session: 1220, hops: hopSizes{1280}}},
		{"a hop that names its size", v4, "203.0.113.7", 12, 1500, 1376, 0, sizes{session: 1304, hops: hopSizes{1376}}},
		{"a session smaller than such a hop", v4, "203.0.113.7", 12, 1500, 1376, 1200, sizes{session: 1200, hops: hopSizes{1376}}},
		{"an IPv6 address inside such a hop", both, "203.0.113.7", 12, 1500, 1280, 0, sizes{session: 1280, hops: hopSizes{1280}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			underUplink(t, test.uplink, nil)
			config := unsizedSession(t, test.address, test.exit, test.junk)
			config.Interface.MTU = uint16(test.size)
			hop := unsizedSession(t, v4, "203.0.113.10", 0)
			hop.Interface.MTU = uint16(test.named)

			if got, _ := sizesOf(config, &Entry{wireGuard: hop}, 0); got != test.want {
				t.Errorf("got %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestTheUplinkIsReadTowardsTheFirstServer(t *testing.T) {
	unsized := unsizedSession(t, "10.9.0.5/32", "203.0.113.7", 0)
	entry := readEntry(t, awgClientJSON())
	asked := underUplink(t, 1492, nil)

	if got, _ := sizesOf(unsized, nil, 0); got.session != 1420 {
		t.Errorf("straight: %d, want 1420", got.session)
	}
	if got, _ := sizesOf(unsized, entry, 0); got.hops[0] != 1376 {
		t.Errorf("through a first hop: %d, want its 1376", got.hops[0])
	}
	want := []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.10")}
	if len(*asked) != 2 || (*asked)[0] != want[0] || (*asked)[1] != want[1] {
		t.Errorf("asked towards %v, want %v", *asked, want)
	}

	if got, _ := sizesOf(wgQuick(t, "10.9.0.5/32", plain, "1280", everywhere), nil, 0); got.session != 1280 {
		t.Errorf("a size the config names: %d, want 1280", got.session)
	}

	underUplink(t, 0, errors.New("no default route"))
	if got, measured := sizesOf(unsized, nil, 0); got.session != awgtunnel.ServerMTU || measured {
		t.Errorf("an unreadable uplink: %d, measured %v; want %d", got.session, measured, awgtunnel.ServerMTU)
	}
}

// throughServers is an entry reached through the others, the nearest to the
// session first. A nil one is a core.
func throughServers(servers ...*wgConfig) *Entry {
	var chain *Entry
	for index := len(servers) - 1; index >= 0; index-- {
		chain = &Entry{before: chain, wireGuard: servers[index]}
	}
	return chain
}

func TestEachServerOfAChainHoldsThePacketsOfTheNext(t *testing.T) {
	const v4, both = "10.9.0.5/32", "10.9.0.5/32, fd00::5/128"
	server := func(junk uint16, named int) *wgConfig {
		config := unsizedSession(t, v4, "203.0.113.10", junk)
		config.Interface.MTU = uint16(named)
		return config
	}
	for _, test := range []struct {
		name    string
		address string
		entry   *Entry
		want    sizes
	}{
		{"three servers", v4, throughServers(server(0, 0), server(0, 0)),
			sizes{session: 1300, hops: hopSizes{1360, 1420}}},
		{"four servers with junk", v4, throughServers(server(12, 0), server(0, 0), server(20, 0)),
			sizes{session: 1228, hops: hopSizes{1288, 1360, 1420}}},
		{"an IPv6 address inside grows every server", both, throughServers(server(0, 0), server(0, 0), server(0, 0)),
			sizes{session: 1280, hops: hopSizes{1340, 1400, 1460}}},
		{"a server in the middle that names its size", v4, throughServers(server(0, 1300), server(0, 0)),
			sizes{session: 1240, hops: hopSizes{1300, 1420}}},
		{"a server behind a core", v4, throughServers(server(0, 0), nil),
			sizes{session: 1360, hops: hopSizes{1420}}},
		{"a core behind a server", v4, throughServers(nil, server(0, 0)),
			sizes{session: 1420, hops: hopSizes{0, 1420}}},
		{"a core between servers", v4, throughServers(server(0, 0), nil, server(32, 0)),
			sizes{session: 1360, hops: hopSizes{1420, 0, 1408}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			underUplink(t, 1500, nil)
			config := unsizedSession(t, test.address, "203.0.113.7", 0)
			if got, _ := sizesOf(config, test.entry, 0); got != test.want {
				t.Errorf("got %+v, want %+v", got, test.want)
			}
		})
	}
}
