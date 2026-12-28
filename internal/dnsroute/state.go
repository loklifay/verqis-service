package dnsroute

// RoutingState is what name routing managed this session, apart from the DNS
// filters: a rule that does nothing looks like one that works.
type RoutingState string

const (
	// No rules about names, or nothing on this host acts on them.
	RoutingOff RoutingState = "off"

	// The routes are in and the answers are being watched.
	RoutingActive RoutingState = "active"

	// The tunnel is up but nothing turns names into routes: the adapter, address,
	// routes or resolver failed. Every name goes the default direction.
	RoutingFailed RoutingState = "failed"

	// The rules act, but some answers went out without their route or refusal
	// and take the default direction until a retry or their lifetime ends.
	RoutingDegraded RoutingState = "degraded"
)

// ResolverState is what the session's resolver managed, apart from routing and the
// DNS filters.
type ResolverState string

const (
	// Nothing asked for a resolver this session.
	ResolverOff ResolverState = "off"

	// It is listening, and everything it was asked to ask is reachable.
	ResolverActive ResolverState = "active"

	// Listening, but the network offered no resolver: bypass names are asked
	// inside the tunnel. The network's doing, unlike [ResolverFailed].
	ResolverNoLocal ResolverState = "no_local_resolver"

	// It was asked for and did not come up.
	ResolverFailed ResolverState = "failed"
)
