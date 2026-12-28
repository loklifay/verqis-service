package proxy

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"verqis.local/netkit/proxyport"
	"verqis.local/netkit/race"
	"verqis.local/netkit/socks5"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/flowcond"
)

const resolveTimeout = 5 * time.Second

// ErrNoPassword: without credentials the port would hand the session to every local process.
var ErrNoPassword = proxyport.ErrNoPassword

// Target is a name (socks5h) or an address (socks5), never both.
type Target = socks5.Target

// Server is one session's listener with its policy and its two ways out.
type Server struct {
	proxyport.Port

	// Policy is what the port opens with, [Server.SetPolicy] replaces it while it runs.
	Policy Policy

	current   atomic.Pointer[Policy]
	revisions atomic.Uint64

	// Tunnel is the way into the session, Bypass the way past it, either may be nil.
	Tunnel Way
	Bypass Way

	// Noted once per session, without the error, which quotes the name.
	unresolvedNoted atomic.Bool
}

// Start opens the port and returns once it listens.
func (s *Server) Start() error {
	s.SetPolicy(s.Policy)
	s.Dial = s.reach
	s.Associate = s.associate
	return s.Port.Start()
}

// SetPolicy decides every flow from now on by [policy]. A flow under way keeps
// the one it began with, so it never changes sides halfway.
func (s *Server) SetPolicy(policy Policy) {
	indexed := policy.Indexed()
	indexed.revision = s.revisions.Add(1)
	s.current.Store(&indexed)
}

func (s *Server) CurrentPolicy() Policy {
	if policy := s.current.Load(); policy != nil {
		return *policy
	}
	return s.Policy
}

// reach dials by the rules, returning [proxyport.ErrRefused] or
// [proxyport.ErrNoWay] for each protocol to word itself.
func (s *Server) reach(ctx context.Context, where Target) (net.Conn, error) {
	policy := s.CurrentPolicy()
	direction, found, unresolved := s.direction(ctx, policy, where)
	if direction == dnsroute.DirectionBlock ||
		policy.RefusesFlow(where.Name, deciding(where, found), flowcond.TCP, where.Port) {
		return nil, proxyport.ErrRefused
	}
	way := s.wayFor(direction)
	if way == nil {
		s.Note("a flow was pointed " + string(direction) + ", which this session has no way of")
		return nil, proxyport.ErrNoWay
	}
	if unresolved && policy.addressRules() {
		// A dial by name would reach an address no rule was asked about.
		return nil, errUnresolved
	}
	inside := direction == dnsroute.DirectionTunnel
	if !where.Named() && !proxyport.Allows(ctx, where.Address, inside) {
		return nil, proxyport.ErrRefused
	}
	if where.Named() && len(found) == 0 && proxyport.FromGuest(ctx) {
		// A dial by name would reach an address the invitation was not asked about.
		if found, _ = s.lookup(ctx, way, where.Name); len(found) == 0 {
			return nil, errUnresolved
		}
		return dialAny(ctx, way, found, where.Port, func(address netip.Addr) bool {
			return proxyport.Allows(ctx, address, inside)
		})
	}
	if !where.Named() || len(found) == 0 {
		return way.Dial(ctx, where)
	}
	allowed := func(address netip.Addr) bool {
		return policy.ForAddress(address) == direction && !policy.holdsAddress(address, flowcond.TCP, where.Port) &&
			proxyport.Allows(ctx, address, inside)
	}
	candidates := s.addressesFor(ctx, policy, direction, where.Name, found, allowed)
	return dialAny(ctx, way, candidates, where.Port, allowed)
}

func dialAny(
	ctx context.Context, way Way, addresses []netip.Addr, port uint16, allowed func(netip.Addr) bool,
) (net.Conn, error) {
	kept := only(addresses, allowed)
	if len(kept) == 0 {
		return nil, proxyport.ErrRefused
	}
	return race.Dial(ctx, kept, func(ctx context.Context, address netip.Addr) (net.Conn, error) {
		return way.Dial(ctx, Target{Address: address, Port: port})
	})
}

// direction answers where a flow goes and, when it had to resolve the name, what it
// [found], the first of which decided. A name rule settles it alone, else the name is
// resolved on the default side. [unresolved] says it found nothing.
func (s *Server) direction(
	ctx context.Context, policy Policy, where Target,
) (direction dnsroute.Direction, found []netip.Addr, unresolved bool) {
	if !where.Named() {
		return policy.ForAddress(where.Address), []netip.Addr{where.Address}, false
	}
	if direction, matched := policy.ForName(where.Name); matched {
		return direction, nil, false
	}
	found, err := s.lookup(ctx, s.wayFor(policy.Names.Default), where.Name)
	if err != nil {
		// An unresolved name takes the default, the dial that follows reports the failure.
		if s.unresolvedNoted.CompareAndSwap(false, true) {
			s.Note("a name could not be looked up before the rules; such flows take the default")
		}
		return policy.Names.Default, nil, true
	}
	return policy.ForAddress(found[0]), found, false
}

// deciding is the address that decided a flow's direction, none where a name rule did.
func deciding(where Target, found []netip.Addr) netip.Addr {
	if !where.Named() {
		return where.Address
	}
	if len(found) > 0 {
		return found[0]
	}
	return netip.Addr{}
}

// addressesFor is what a flow the first of [found] sent [direction] may go to, the first
// address sure to be [allowed]. Leaving by another side than the default, the name is
// resolved again for that side and starts at the first address allowed there.
func (s *Server) addressesFor(
	ctx context.Context, policy Policy, direction dnsroute.Direction, name string, found []netip.Addr,
	allowed func(netip.Addr) bool,
) []netip.Addr {
	if direction == policy.Names.Default {
		return found
	}
	nearer, err := s.lookup(ctx, s.wayFor(direction), name)
	if err != nil {
		return found
	}
	for index, address := range nearer {
		if allowed(address) {
			return nearer[index:]
		}
	}
	return found
}

func only(addresses []netip.Addr, allowed func(netip.Addr) bool) []netip.Addr {
	var kept []netip.Addr
	for _, address := range addresses {
		if allowed(address) {
			kept = append(kept, address)
		}
	}
	return kept
}

func (s *Server) lookup(ctx context.Context, way Way, name string) ([]netip.Addr, error) {
	if way == nil {
		return nil, proxyport.ErrNoWay
	}
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	found, err := way.Resolve(ctx, name)
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, proxyport.ErrNoWay
	}
	unmapped := make([]netip.Addr, len(found))
	for index, address := range found {
		unmapped[index] = address.Unmap()
	}
	return unmapped, nil
}

func (s *Server) wayFor(direction dnsroute.Direction) Way {
	switch direction {
	case dnsroute.DirectionBypass:
		return s.Bypass
	case dnsroute.DirectionTunnel:
		return s.Tunnel
	default:
		return nil
	}
}
