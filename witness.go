package prefixlease

import (
	"iter"
	"net/netip"
	"time"
)

// Witness is a directed neighbor receipt together with the binding it proved.
type Witness struct {
	// Address is the member's bound address and subnet length.
	Address netip.Prefix
	// Peer is the neighbor that answered the probe.
	Peer netip.Addr
	// Receipt contains the response and binding lifetimes.
	Receipt Receipt
	// Binding is the local publication's interface incarnation.
	Binding uint64
	// Index is the observed interface index.
	Index int
}

func (w Witness) usable(now time.Time) bool {
	return w.validPath() &&
		w.Receipt.Member > 0 && w.Receipt.Check != ([32]byte{}) && w.Receipt.ValidUntil.After(now) &&
		(w.Receipt.BindingUntil.IsZero() || w.Receipt.BindingUntil.After(now))
}

func (w Witness) validPath() bool {
	return w.Address.IsValid() && !w.Address.Addr().Is4In6() && !w.Peer.Is4In6() && w.Peer.BitLen() == w.Address.Addr().BitLen() && w.Index > 0 && w.Binding > 0
}

func (w Witness) sameBinding(other Witness) bool {
	return w.Binding == other.Binding && w.Index == other.Index && w.Address == other.Address && w.Peer == other.Peer &&
		w.Receipt.Check == other.Receipt.Check && w.Receipt.Member == other.Receipt.Member
}

// WitnessUpdate holds the port's current IPv4 and IPv6 paths.
type WitnessUpdate struct {
	// Confirmed is the address of a newly authenticated response, if any.
	Confirmed netip.Addr
	// Paths contains the IPv4 path followed by the IPv6 path.
	Paths [2]Witness
}

// Witnesses fences independently verified address families. Serialize access.
// The zero value is ready to use.
type Witnesses[Port comparable] struct {
	ports map[Port][2]Witness
}

// Update accepts a fresh receipt for Confirmed and refreshes binding lifetimes
// for surviving receipts. Cached port state cannot reintroduce a retired
// receipt or extend its validity. Paths containing mapped IPv4 addresses
// are rejected. A mapped confirmation is matched against native IPv4.
func (s *Witnesses[Port]) Update(port Port, observed WitnessUpdate, now time.Time) bool {
	old := s.ports[port]
	next := observed.Paths
	confirmed := observed.Confirmed.Unmap()
	for i, w := range observed.Paths {
		if !w.usable(now) || w.Address.Addr().Is4() != (i == 0) {
			next[i] = Witness{}
			continue
		}
		if w.Address.Addr() != confirmed {
			if !old[i].usable(now) || !w.sameBinding(old[i]) {
				next[i] = Witness{}
				continue
			}
			next[i].Receipt.ValidUntil = Earlier(w.Receipt.ValidUntil, old[i].Receipt.ValidUntil)
		}
	}
	if old == next {
		return false
	}
	s.store(port, next)
	return true
}

// Retain retires expired receipts and paths rejected by the current policy.
func (s *Witnesses[Port]) Retain(now time.Time, allow func(Port, Witness) bool) {
	for port, paths := range s.ports {
		for i, w := range paths {
			if !w.usable(now) || allow != nil && !allow(port, w) {
				paths[i] = Witness{}
			}
		}
		s.store(port, paths)
	}
}

func (s *Witnesses[Port]) store(port Port, paths [2]Witness) {
	if paths == ([2]Witness{}) {
		delete(s.ports, port)
		return
	}
	if s.ports == nil {
		s.ports = make(map[Port][2]Witness)
	}
	s.ports[port] = paths
}

// All iterates retained receipts. Call Retain for the current time and policy
// before reading. Do not modify the set during iteration.
func (s *Witnesses[Port]) All() iter.Seq2[Port, Witness] {
	return func(yield func(Port, Witness) bool) {
		for port, paths := range s.ports {
			for _, w := range paths {
				if w.Address.IsValid() && !yield(port, w) {
					return
				}
			}
		}
	}
}

// Clear withdraws all receipts.
func (s *Witnesses[Port]) Clear() { s.ports = nil }
