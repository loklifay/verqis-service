package dnsroute

import (
	"slices"

	"verqis-service/internal/flowcond"
	"verqis.local/netkit/nameindex"
)

// heldNames are the name refusals held to a protocol or ports. They stay out of
// [Rules.names], so a question without a flow never meets them.
type heldNames struct {
	lists nameindex.Lists[heldMatch]

	// ranks places each expression and category, plain or held, by the first rule written with it.
	ranks map[string]int
}

// heldMatch is one held rule that matches a name.
type heldMatch struct {
	value nameindex.Value
	when  flowcond.Condition
}

func (h *heldNames) empty() bool { return h.lists.Empty() }

func (h *heldNames) rank(expression string) int {
	if h.ranks == nil {
		h.ranks = map[string]int{}
	}
	rank, ranked := h.ranks[expression]
	if !ranked {
		rank = len(h.ranks)
		h.ranks[expression] = rank
	}
	return rank
}

func (h *heldNames) add(kind Kind, value string, when flowcond.Condition) {
	if kind == KindDomain {
		h.lists.AddName(value, heldMatch{value: nameindex.Value{By: nameindex.ByName, Text: value}, when: when})
	} else {
		h.lists.AddZone(value, heldMatch{value: nameindex.Value{By: nameindex.ByZone, Text: value}, when: when})
	}
}

// addPattern answers false for an expression RE2 refuses.
func (h *heldNames) addPattern(value string, when flowcond.Condition) bool {
	held := heldMatch{value: nameindex.Value{By: nameindex.ByPattern, Text: value}, when: when}
	return h.lists.AddPattern(value, h.rank(value), held)
}

func (h *heldNames) addCategory(code string, category nameindex.Category, when flowcond.Condition) {
	held := heldMatch{value: nameindex.Value{By: nameindex.ByCategory, Text: code}, when: when}
	h.lists.AddCategory(code, category, h.rank(code), held)
}

// HeldFor answers the conditions of the held refusals that act for [name]: each
// held rule whose value is at least as specific as the plain rule matching the
// name. Every held rule refuses, so together they refuse what each would.
func (r Rules) HeldFor(name string) []flowcond.Condition {
	if r.held.empty() {
		return nil
	}
	return r.actingFor(canonical(name))
}

// actingFor stands apart from [Rules.HeldFor] as its walk moves the rules to the heap, which
// a session without held rules would pay for at each datagram.
func (r Rules) actingFor(target string) []flowcond.Condition {
	_, plain, found := r.names.Find(target)
	var acting []flowcond.Condition
	for held := range r.held.lists.Matching(target) {
		if (!found || held.value.Outranks(plain, r.held.ranks)) && !slices.Contains(acting, held.when) {
			acting = append(acting, held.when)
		}
	}
	return acting
}

func (r Rules) AnyHeld() bool { return !r.held.empty() }
