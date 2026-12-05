package prefixlease

import (
	"net/netip"
	"slices"
	"time"
)

// Lifetime is a platform observation. A known zero deadline means infinity.
type Lifetime struct {
	// Until is the observed deadline.
	Until time.Time
	// Known reports whether the platform supplied a lifetime.
	Known bool
}

// Assignment is an observed on-link network and its assignment lifetimes.
type Assignment struct {
	// Network is the assigned subnet.
	Network netip.Prefix
	// Preferred is the lifetime for preferred use.
	Preferred Lifetime
	// Valid is the lifetime for all use.
	Valid Lifetime
	// Source is the observed assignment method.
	Source Source
}

// Route describes the host's effective forwarding decision for a prefix.
type Route struct {
	// Prefix is the destination subnet of the route.
	Prefix netip.Prefix
	// Index is the egress interface index.
	Index int
	// OnLink reports whether the route uses the interface directly.
	OnLink bool
}

// Candidate creates a path from current on-link evidence. More-specific
// routes which bypass this interface invalidate the candidate.
func (a Assignment) Candidate(iface Interface, routes []Route, now time.Time) (Prefix, bool) {
	if !canonicalNetwork(a.Network) || iface.Index <= 0 || !a.Valid.Known || !a.Preferred.Known {
		return Prefix{}, false
	}
	if slices.ContainsFunc(routes, func(r Route) bool {
		return r.Prefix.Bits() >= a.Network.Bits() && a.Network.Overlaps(r.Prefix) && (r.Index != iface.Index || !r.OnLink)
	}) {
		return Prefix{}, false
	}
	p := Prefix{Network: a.Network, Source: a.Source, ValidUntil: a.Valid.Until, PreferredUntil: Earlier(a.Preferred.Until, a.Valid.Until)}
	return p, p.Usable(now) && validPrefix(p)
}

// Bind combines an interface path and a verified member return receipt. Each
// receipt carries only the binding and validity of that family.
func (p Prefix) Bind(receipt Receipt, now time.Time) (Prefix, bool) {
	p.Member = receipt.Member
	p.Check = receipt.Check
	p.ValidUntil = Earlier(p.ValidUntil, Earlier(receipt.ValidUntil, receipt.BindingUntil))
	p.PreferredUntil = Earlier(p.PreferredUntil, Earlier(receipt.PreferredUntil, p.ValidUntil))
	return p, receipt.Member > 0 && receipt.Check != ([32]byte{}) && receipt.ValidUntil.After(now) && p.Usable(now)
}

// Receipt contains the validated peer response and current binding lifetimes.
type Receipt struct {
	// ValidUntil is the finite deadline of the validated peer response.
	ValidUntil time.Time
	// BindingUntil is the binding deadline. Zero denotes infinity.
	BindingUntil time.Time
	// PreferredUntil is the preferred binding deadline. Zero denotes infinity.
	PreferredUntil time.Time
	// Check is the authorization digest of the verified path.
	Check [32]byte
	// Member identifies the member that proved the path.
	Member uint64
}

// RouteSample selects a nonlocal address for a forwarding lookup.
func RouteSample(p netip.Prefix, local []netip.Addr) netip.Addr {
	if !p.IsValid() || p.Addr().Is4In6() {
		return netip.Addr{}
	}
	p = p.Masked()
	own := make(map[netip.Addr]struct{}, len(local))
	for _, addr := range local {
		own[addr.Unmap().WithZone("")] = struct{}{}
	}
	a := p.Addr()
	if p.Bits() < a.BitLen()-1 {
		a = a.Next()
	}
	for p.Contains(a) {
		if a.Is4() && p.Bits() < 31 && !p.Contains(a.Next()) {
			break // subnet broadcast
		}
		if _, found := own[a]; !found {
			return a
		}
		a = a.Next()
	}
	return netip.Addr{}
}

// ReturnPath is a two-way forwarding query for a virtual address and a host
// reachable through the observed interface.
type ReturnPath struct {
	// Virtual is the virtual address being verified.
	Virtual netip.Addr
	// Target is the sampled address on the observed subnet.
	Target netip.Addr
	// Interface is the interface through which forwarding must work.
	Interface Interface
}

// VerifyReturn verifies all the required return paths through one interface.
// check should query the platform's effective forwarding state in both
// directions and reject a route using the wrong interface.
func VerifyReturn(iface Interface, network netip.Prefix, virtual, local []netip.Addr, check func(ReturnPath) error) bool {
	if iface.Index <= 0 || iface.Name == "" || len(virtual) == 0 || check == nil {
		return false
	}
	target := RouteSample(network, local)
	if !target.IsValid() {
		return false
	}
	for _, vip := range virtual {
		if !validReturnAddress(vip, target, network) || check(ReturnPath{Interface: iface, Virtual: vip, Target: target}) != nil {
			return false
		}
	}
	return true
}

func validReturnAddress(vip, target netip.Addr, network netip.Prefix) bool {
	return vip.Zone() == "" && !vip.Is4In6() && vip.BitLen() == target.BitLen() && !network.Contains(vip)
}
