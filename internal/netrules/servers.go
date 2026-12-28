package netrules

import (
	"slices"

	"verqis-service/internal/netid"
)

// Way is a server and the container a session enters it by. A config by hand
// names neither.
type Way struct {
	ServerID  string
	Container string
}

// Same tells one way from another, by the server alone where either names no
// container.
func (w Way) Same(other Way) bool {
	return w.ServerID == other.ServerID &&
		(w.Container == other.Container || w.Container == "" || other.Container == "")
}

// ServerChoice is the session raised on every network of Transport, or only on
// the one Network names. The second outranks the first.
type ServerChoice struct {
	Transport netid.Transport
	Network   *netid.Fingerprint
	Way

	// Named is a choice of the container too, not only of the server.
	Named  bool
	Config []byte
}

// Standing is the session a move is judged against.
type Standing struct {
	Way

	// Moved is a session a network's rule raised, on the way it names.
	Moved bool

	// Passed are the containers of its server that did not answer on this network.
	Passed []string
}

// TargetFor is the session to raise on [current], or false where the one
// standing stays. A choice of the server alone leaves a way in a fallback took,
// and means the way of [base] where the client raised that very server.
func TargetFor(choices []ServerChoice, base ServerChoice, current netid.Fingerprint, standing Standing) (ServerChoice, bool) {
	target, byContainer := base, true
	if choice, ok := ServerFor(choices, current); ok && (choice.Named || choice.ServerID != base.ServerID) {
		target, byContainer = choice, choice.Named || standing.Moved
	}
	if target.ServerID != standing.ServerID {
		return target, true
	}
	moves := byContainer && !target.Same(standing.Way) && !slices.Contains(standing.Passed, target.Container)
	return target, moves
}

// ServerFor is the choice for [current], or false where none names it and the
// session the client raised stands.
func ServerFor(choices []ServerChoice, current netid.Fingerprint) (ServerChoice, bool) {
	if !current.Known() {
		return ServerChoice{}, false
	}
	for _, choice := range choices {
		if choice.Network != nil && *choice.Network == current {
			return choice, true
		}
	}
	for _, choice := range choices {
		if choice.Network == nil && choice.Transport == current.Transport {
			return choice, true
		}
	}
	return ServerChoice{}, false
}
