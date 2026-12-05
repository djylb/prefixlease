package prefixlease

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"time"
)

// Grant identifies a set of return paths and the interface it may use.
type Grant struct {
	// Name identifies the authorized set.
	Name string
	// Interface names the interface authorized for the set.
	Interface string
}

// Observation holds the verified return paths for one grant. Prefix versions
// are assigned by Publisher.
type Observation struct {
	// Name identifies the grant.
	Name string
	// Prefixes carries the complete observed proof set.
	Prefixes []Prefix
	// Interface identifies the interface observed for the grant.
	Interface Interface
	// Limited withdraws the set because it exceeds these limits; set
	// LimitBytes when the encoding exceeds the transport's budget. More
	// than MaxEntries prefixes set LimitCount without an error.
	Limited Limit
}

// Publication holds the current snapshot and its local continuity information.
type Publication struct {
	first map[prefixKey]uint64
	// Snapshot holds the current local proofs.
	Snapshot Snapshot
	// Binding changes when the observed interface is replaced or retired.
	Binding uint64
}

// Admits reports whether a signed version still refers to a usable proof.
// Pass a proof from this publication's Snapshot.
func (p Publication) Admits(proof Prefix, version uint64, now time.Time) bool {
	first := p.first[proof.key()]
	return first != 0 && version >= first && version <= proof.Version && proof.Usable(now)
}

// Publisher assigns versions and retires stale proofs. Its zero value is ready
// to use. Serialize calls and publish the resulting snapshots in call order.
type Publisher struct {
	grants  map[string]string
	current map[string]Publication
	version uint64

	// Floor is the last version used by a previous publisher for the same
	// origin. Set it before use to make the first new version greater than Floor.
	Floor uint64
}

// SetGrants replaces the set of authorized names and tears down observations
// whose grants disappeared. retain can also reject a surviving proof whose
// path-specific authorization changed. It returns snapshots to transmit.
func (p *Publisher) SetGrants(grants []Grant, now time.Time, retain func(Grant, Prefix) bool) []Snapshot {
	p.grants = make(map[string]string, len(grants))
	for _, g := range grants {
		p.grants[g.Name] = g.Interface
	}
	return p.Retain(now, func(g Grant, _ Interface, proof Prefix) (Prefix, bool) {
		return proof, retain == nil || retain(g, proof)
	})
}

// Retain fences paths that have lost local evidence before starting any new
// lookups. The callback may shorten a retained path's lifetimes.
func (p *Publisher) Retain(now time.Time, retain func(Grant, Interface, Prefix) (Prefix, bool)) []Snapshot {
	var observed []Observation
	for _, name := range slices.Sorted(maps.Keys(p.current)) {
		s := p.current[name].Snapshot
		if p.grants[name] != s.Interface.Name {
			continue
		}
		o := Observation{Name: name, Interface: s.Interface}
		for _, proof := range s.Prefixes {
			if !proof.Usable(now) {
				continue
			}
			next, ok := retain(Grant{Name: name, Interface: s.Interface.Name}, s.Interface, proof)
			if ok && sameProof(next, proof) {
				proof.ValidUntil = Earlier(proof.ValidUntil, next.ValidUntil)
				proof.PreferredUntil = Earlier(Earlier(proof.PreferredUntil, next.PreferredUntil), proof.ValidUntil)
				if proof.Usable(now) {
					o.Prefixes = append(o.Prefixes, proof)
				}
			}
		}
		observed = append(observed, o)
	}
	return p.replace(observed, now)
}

// Observe replaces the complete verified state. A missing or changed interface
// retires its previous proof versions. Invalid observations and proofs are
// omitted and reported as Errors. Send the returned updates even on error.
// Elapsed proofs are omitted as part of normal expiry. Prefix versions in the
// input are ignored.
func (p *Publisher) Observe(observed []Observation, now time.Time) ([]Snapshot, error) {
	valid := make([]Observation, 0, len(observed))
	seen := make(map[string]struct{}, len(observed))
	var problems Errors
	for i, o := range observed {
		if _, duplicate := seen[o.Name]; duplicate || !o.matchesGrant(p.grants[o.Name]) {
			problems = append(problems, FieldError{Field: fmt.Sprintf("observations[%d]", i)})
			continue
		}
		seen[o.Name] = struct{}{}
		if o.Limited&^limitMask != 0 {
			problems = append(problems, FieldError{Field: fmt.Sprintf("observations[%d].limited", i)})
			continue
		}
		if len(o.Prefixes) > MaxEntries {
			o.Limited |= LimitCount
		}
		if o.Limited != 0 {
			o.Prefixes = nil
		}
		o.Prefixes = observedProofs(o, i, now, &problems)
		valid = append(valid, o)
	}
	updates := p.replace(valid, now)
	if len(problems) != 0 {
		return updates, problems
	}
	return updates, nil
}

func (o Observation) matchesGrant(iface string) bool {
	return o.Name != "" && iface != "" && iface == o.Interface.Name && o.Interface.Index >= 0
}

func observedProofs(o Observation, index int, now time.Time, problems *Errors) []Prefix {
	if len(o.Prefixes) == 0 {
		return nil
	}
	if o.Interface.Index == 0 {
		*problems = append(*problems, FieldError{Field: fmt.Sprintf("observations[%d].prefixes", index)})
		return nil
	}
	proofs := make([]Prefix, 0, len(o.Prefixes))
	seen := make(map[prefixKey]struct{}, len(o.Prefixes))
	for i, proof := range o.Prefixes {
		_, duplicate := seen[proof.key()]
		if duplicate || !validPrefix(proof) {
			*problems = append(*problems, FieldError{Field: fmt.Sprintf("observations[%d].prefixes[%d]", index, i)})
			continue
		}
		if proof.Usable(now) {
			seen[proof.key()] = struct{}{}
			proofs = append(proofs, proof)
		}
	}
	return proofs
}

func (p *Publisher) replace(observed []Observation, now time.Time) []Snapshot {
	p.version = max(p.version, p.Floor)
	next := make(map[string]Publication, len(observed))
	var updates []Snapshot
	for _, o := range observed {
		v := p.observe(o, now)
		if v.Snapshot.Version != p.current[o.Name].Snapshot.Version {
			updates = append(updates, v.Snapshot.clone())
		}
		next[o.Name] = v
	}
	for _, name := range slices.Sorted(maps.Keys(p.current)) {
		if _, ok := next[name]; ok {
			continue
		}
		s := p.current[name].Snapshot
		s.Prefixes, s.Version = nil, p.advance()
		updates = append(updates, s)
	}
	p.current = next
	return updates
}

func (p *Publisher) observe(o Observation, now time.Time) Publication {
	prior := p.current[o.Name]
	s := Snapshot{Name: o.Name, Interface: o.Interface, Limited: o.Limited}
	v := Publication{first: make(map[prefixKey]uint64)}
	if prior.Snapshot.Interface == o.Interface {
		v.Binding = prior.Binding
	}
	old := make(map[prefixKey]Prefix, len(prior.Snapshot.Prefixes))
	if v.Binding != 0 {
		for _, proof := range prior.Snapshot.Prefixes {
			old[proof.key()] = proof
		}
	}
	for _, proof := range o.Prefixes {
		key := proof.key()
		proof.Version = p.version + 1
		first := proof.Version
		if prev, ok := old[key]; ok && prev.Usable(now) && sameProof(prev, proof) {
			first = prior.first[key]
			proof.Version = retainedProofVersion(prev, proof)
		}
		v.first[key] = first
		s.Prefixes = append(s.Prefixes, proof)
	}
	slices.SortFunc(s.Prefixes, comparePrefix)
	s.Version = prior.Snapshot.Version
	if !s.Equal(prior.Snapshot) {
		s.Version = p.advance()
	}
	if v.Binding == 0 {
		v.Binding = s.Version
	}
	v.Snapshot = s
	return v
}

func retainedProofVersion(prev, proof Prefix) uint64 {
	if Earlier(prev.ValidUntil, proof.ValidUntil).Equal(proof.ValidUntil) && Earlier(prev.PreferredUntil, proof.PreferredUntil).Equal(proof.PreferredUntil) {
		return prev.Version
	}
	return proof.Version
}

func (p *Publisher) advance() uint64 {
	if p.version == math.MaxUint64 {
		panic("prefixlease: publisher version exhausted")
	}
	p.version++
	return p.version
}

// Withdraw retires all observations. New observations must receive new versions.
func (p *Publisher) Withdraw() []Snapshot { return p.replace(nil, time.Time{}) }

// Current returns a copy of the local publication. An unknown name has a zero snapshot.
func (p *Publisher) Current(name string) Publication {
	v := p.current[name]
	v.Snapshot = v.Snapshot.clone()
	return v
}
