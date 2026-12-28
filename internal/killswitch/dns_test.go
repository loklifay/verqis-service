package killswitch

import (
	"net/netip"
	"slices"
	"testing"
)

func addresses(t *testing.T, values ...string) []netip.Addr {
	t.Helper()
	parsed := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		address, err := netip.ParseAddr(value)
		if err != nil {
			t.Fatalf("%q is not an address: %v", value, err)
		}
		parsed = append(parsed, address)
	}
	return parsed
}

func filtersMatching(plan []dnsFilter, family dnsFamily, match dnsMatch) []dnsFilter {
	found := make([]dnsFilter, 0, 1)
	for _, filter := range plan {
		if filter.Family == family && filter.Match == match {
			found = append(found, filter)
		}
	}
	return found
}

func TestNothingIsPlannedWithoutAResolverToPermit(t *testing.T) {
	if plan := planDNSGuard(nil, nil, nil); plan != nil {
		t.Fatalf("planned %d filters with no resolver to permit", len(plan))
	}
	if plan := planDNSGuard([]netip.Addr{{}}, nil, nil); plan != nil {
		t.Fatalf("planned %d filters from an address that is not one", len(plan))
	}
	if plan := planDNSGuard(nil, addresses(t, "9.9.9.9"), nil); plan != nil {
		t.Fatalf("planned %d filters from an exception alone", len(plan))
	}
}

func TestBothFamiliesAreBlocked(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2"), nil, nil)

	for _, family := range []dnsFamily{familyV4, familyV6} {
		blocks := filtersMatching(plan, family, matchAnything)
		if len(blocks) != 1 {
			t.Fatalf("%s has %d blocking filters, want 1", family, len(blocks))
		}
		if blocks[0].Permit {
			t.Errorf("the %s block permits", family)
		}
	}
}

func TestEveryPermitOutranksEveryBlock(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2", "1.0.0.1", "2606:4700:4700::1111"), nil, nil)

	for _, blocking := range plan {
		if blocking.Permit {
			continue
		}
		for _, permitting := range plan {
			if !permitting.Permit || permitting.Family != blocking.Family {
				continue
			}
			if permitting.Weight <= blocking.Weight {
				t.Errorf("%q weighs %d against the block at %d",
					permitting.Name, permitting.Weight, blocking.Weight)
			}
		}
	}
}

func TestResolversGoToTheFamilyTheyBelongTo(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2", "1.0.0.1", "2606:4700:4700::1111"), nil, nil)

	v4 := filtersMatching(plan, familyV4, matchResolvers)
	if len(v4) != 1 || len(v4[0].Resolvers) != 2 {
		t.Fatalf("IPv4 permits %v", v4)
	}
	v6 := filtersMatching(plan, familyV6, matchResolvers)
	if len(v6) != 1 || len(v6[0].Resolvers) != 1 {
		t.Fatalf("IPv6 permits %v", v6)
	}
	if v6[0].Resolvers[0].String() != "2606:4700:4700::1111" {
		t.Errorf("IPv6 permits %v", v6[0].Resolvers)
	}
}

func TestAFamilyWithNoResolverIsStillBlocked(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2"), nil, nil)

	if len(filtersMatching(plan, familyV6, matchAnything)) != 1 {
		t.Error("IPv6 was left open because no resolver of that family was named")
	}
	if permits := filtersMatching(plan, familyV6, matchResolvers); len(permits) != 0 {
		t.Errorf("IPv6 permits %d resolvers that were never named", len(permits))
	}
}

func TestLoopbackAndTheServiceAreLetThroughOnBothFamilies(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2"), nil, nil)

	for _, family := range []dnsFamily{familyV4, familyV6} {
		for _, match := range []dnsMatch{matchLoopback, matchOwnProcess} {
			found := filtersMatching(plan, family, match)
			if len(found) != 1 {
				t.Fatalf("%s has %d filters of match %d, want 1", family, len(found), match)
			}
			if !found[0].Permit {
				t.Errorf("%q blocks", found[0].Name)
			}
		}
	}
}

func TestTheSameResolverTwiceIsOneCondition(t *testing.T) {
	plan := planDNSGuard(addresses(t, "1.0.0.1", "1.0.0.1", "::ffff:1.0.0.1"), nil, nil)

	permits := filtersMatching(plan, familyV4, matchResolvers)
	if len(permits) != 1 || len(permits[0].Resolvers) != 1 {
		t.Fatalf("the same resolver produced %v", permits)
	}
	if len(filtersMatching(plan, familyV6, matchResolvers)) != 0 {
		t.Error("an IPv4 address written in IPv6 form was permitted as IPv6")
	}
}

func blockedEncrypted(t *testing.T, plan []dnsFilter, family dnsFamily) []netip.Addr {
	t.Helper()
	found := filtersMatching(plan, family, matchEncrypted)
	if len(found) != 1 {
		t.Fatalf("%s has %d filters against the public resolvers, want 1", family, len(found))
	}
	if found[0].Permit {
		t.Errorf("%q permits", found[0].Name)
	}
	return found[0].Resolvers
}

func TestThePublicEncryptedResolversAreBlockedOnBothFamilies(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2"), nil, nil)

	for _, family := range []dnsFamily{familyV4, familyV6} {
		blocked := blockedEncrypted(t, plan, family)
		if len(blocked) == 0 {
			t.Fatalf("%s blocks no public resolver at all", family)
		}
		for _, address := range blocked {
			if familyOf(address) != family {
				t.Errorf("%s blocks %s, which belongs to the other family", family, address)
			}
		}
	}
}

func TestEveryFilterNamesThePortsOfItsPurpose(t *testing.T) {
	plan := planDNSGuard(
		addresses(t, "10.8.1.2"), addresses(t, "9.9.9.9"), addresses(t, "1.1.1.1"))

	for _, filter := range plan {
		want := plainDNSPorts
		switch filter.Match {
		case matchEncrypted, matchOwnUpstream:
			want = encryptedDNSPorts
		case matchExceptions:
			want = exceptionPorts
		}
		if !slices.Equal(filter.Ports, want) {
			t.Errorf("%q names %v, want %v", filter.Name, filter.Ports, want)
		}
	}
}

func TestANamedExceptionIsReachableOnPlainDNS(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2"), addresses(t, "9.9.9.9", "2620:fe::fe"), nil)

	for _, family := range []dnsFamily{familyV4, familyV6} {
		found := filtersMatching(plan, family, matchExceptions)
		if len(found) != 1 {
			t.Fatalf("%s has %d filters for the exceptions, want 1", family, len(found))
		}
		if !found[0].Permit {
			t.Errorf("%q blocks the machine it was meant to open", found[0].Name)
		}
		if len(found[0].Resolvers) != 1 {
			t.Errorf("%s permits %v", family, found[0].Resolvers)
		}
	}
}

func TestAnExceptionThatIsAlreadyAResolverIsPermittedOnce(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2"), addresses(t, "10.8.1.2"), nil)

	if permits := filtersMatching(plan, familyV4, matchExceptions); len(permits) != 0 {
		t.Fatalf("the same address was permitted twice: %v", permits)
	}
	if permits := filtersMatching(plan, familyV4, matchResolvers); len(permits) != 1 {
		t.Fatalf("the tunnel resolvers are permitted by %d filters, want 1", len(permits))
	}
}

func TestNothingIsPermittedWithoutAnException(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2"), nil, nil)

	for _, family := range []dnsFamily{familyV4, familyV6} {
		if permits := filtersMatching(plan, family, matchExceptions); len(permits) != 0 {
			t.Errorf("%s opened %d filters nobody asked for", family, len(permits))
		}
	}
}

func TestATrustedResolverIsNotBlockedOnTheEncryptedPorts(t *testing.T) {
	cases := []struct {
		name     string
		allowed  []netip.Addr
		excepted []netip.Addr
	}{
		{"the tunnel resolves through it", addresses(t, "10.8.1.2", "9.9.9.9"), nil},
		{"the kill switch leaves it reachable", addresses(t, "10.8.1.2"), addresses(t, "9.9.9.9")},
	}
	quad9 := netip.MustParseAddr("9.9.9.9")

	for _, item := range cases {
		plan := planDNSGuard(item.allowed, item.excepted, nil)
		for _, address := range blockedEncrypted(t, plan, familyV4) {
			if address == quad9 {
				t.Errorf("%s: 9.9.9.9 is blocked on 443", item.name)
			}
		}
	}
}

func TestTheEncryptedUpstreamIsOpenedToTheServiceAlone(t *testing.T) {
	plan := planDNSGuard(
		addresses(t, "10.8.1.2"), nil, addresses(t, "1.1.1.1", "2606:4700:4700::1111"))

	for _, family := range []dnsFamily{familyV4, familyV6} {
		found := filtersMatching(plan, family, matchOwnUpstream)
		if len(found) != 1 {
			t.Fatalf("%s has %d filters for the upstream, want 1", family, len(found))
		}
		if !found[0].Permit {
			t.Errorf("%s: the upstream of the session is blocked", family)
		}
		if !slices.Equal(found[0].Ports, encryptedDNSPorts) {
			t.Errorf("%s names %v, want the encrypted ports", family, found[0].Ports)
		}
		if len(found[0].Resolvers) != 1 {
			t.Errorf("%s carries %v, want the address of its own family",
				family, found[0].Resolvers)
		}
		for _, blocking := range filtersMatching(plan, family, matchEncrypted) {
			if found[0].Weight <= blocking.Weight {
				t.Errorf("%s: the permit weighs %d against a block of %d",
					family, found[0].Weight, blocking.Weight)
			}
		}
	}
}

func TestTheEncryptedUpstreamStaysBlockedForEverybodyElse(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2"), nil, addresses(t, "1.1.1.1"))

	cloudflare := netip.MustParseAddr("1.1.1.1")
	found := false
	for _, address := range blockedEncrypted(t, plan, familyV4) {
		if address == cloudflare {
			found = true
		}
	}
	if !found {
		t.Error("the upstream of the session was opened to the whole machine")
	}
}

func TestWithoutAnEncryptedUpstreamNothingOpensTheEncryptedPorts(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2"), nil, nil)

	for _, family := range []dnsFamily{familyV4, familyV6} {
		if found := filtersMatching(plan, family, matchOwnUpstream); len(found) != 0 {
			t.Errorf("%s opened %d filters nobody asked for", family, len(found))
		}
	}
}

func TestAnExceptionOfTheOtherFamilyLeavesTheListAlone(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2"), addresses(t, "2606:4700:4700::1111"), nil)

	cloudflare := netip.MustParseAddr("1.1.1.1")
	found := false
	for _, address := range blockedEncrypted(t, plan, familyV4) {
		if address == cloudflare {
			found = true
		}
	}
	if !found {
		t.Error("an IPv6 exception took the IPv4 address of the same resolver with it")
	}
}

// A range here would take sites down with the resolver. No duplicates or mapped forms either.
func TestEveryPublicResolverIsOneAddress(t *testing.T) {
	seen := map[netip.Addr]bool{}
	families := map[dnsFamily]int{}

	for _, address := range encryptedResolvers {
		if !address.IsValid() {
			t.Fatalf("%v is not an address", address)
		}
		if address != address.Unmap() {
			t.Errorf("%s is written in the mapped form", address)
		}
		if seen[address] {
			t.Errorf("%s is in the list twice", address)
		}
		seen[address] = true
		families[familyOf(address)]++
	}
	if families[familyV4] == 0 || families[familyV6] == 0 {
		t.Fatalf("the list covers %v, want both families", families)
	}
}

func TestEveryFilterIsNamed(t *testing.T) {
	plan := planDNSGuard(addresses(t, "10.8.1.2", "2606:4700:4700::1111"), nil, nil)

	seen := map[string]bool{}
	for _, filter := range plan {
		if filter.Name == "" {
			t.Fatal("a filter with no name would be anonymous in a WFP dump")
		}
		if seen[filter.Name] {
			t.Errorf("two filters are both called %q", filter.Name)
		}
		seen[filter.Name] = true
	}
}
