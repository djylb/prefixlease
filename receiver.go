package prefixlease

import (
	"maps"
	"slices"
	"time"
)

// Receiver keeps version floors for origins and snapshot names until Forget.
// The zero value is ready to use. Serialize calls to a Receiver.
// The caller enforces its per-origin name limit with Count before accepting
// a new name. An unseen name has version zero in Current.
type Receiver[Origin comparable] struct {
	origins map[Origin]map[string]Snapshot
}

// Acceptance describes how the receiver applied an authenticated snapshot.
type Acceptance uint8

const (
	// Invalid means the snapshot is malformed and Accept returned an error.
	Invalid Acceptance = iota
	// Stale means the snapshot failed the version or interface fence.
	Stale
	// Unchanged means the snapshot was current and did not change any proof.
	Unchanged
	// Changed means the floor, interface, proofs or deadlines changed.
	Changed
)

// Accept applies a complete snapshot. A replay can shorten the lifetime of
// retained proofs. Once removed, a proof needs a version above the floor to
// become usable again. received is in the receiver's clock domain.
func (r *Receiver[Origin]) Accept(origin Origin, s Snapshot, received time.Time) (Acceptance, error) {
	if err := s.Validate(); err != nil {
		return Invalid, err
	}
	byName := r.origins[origin]
	old := byName[s.Name]
	if s.Version < old.Version || s.Version == old.Version && s.Interface != old.Interface {
		return Stale, nil
	}
	next := s.receivedFrom(old, received)
	if old.Equal(next) {
		return Unchanged, nil
	}
	if byName == nil {
		if r.origins == nil {
			r.origins = make(map[Origin]map[string]Snapshot)
		}
		byName = make(map[string]Snapshot)
		r.origins[origin] = byName
	}
	byName[s.Name] = next
	return Changed, nil
}

func (s Snapshot) receivedFrom(old Snapshot, received time.Time) Snapshot {
	prior := make(map[prefixKey]Prefix, len(old.Prefixes))
	for _, p := range old.Prefixes {
		prior[p.key()] = p
	}
	next := s
	next.Prefixes = nil
	for _, p := range s.Prefixes {
		if p.Version <= old.Version {
			v, ok := prior[p.key()]
			if !ok || !v.Usable(received) || v.Version != p.Version || !sameProof(v, p) || old.Interface != s.Interface {
				continue
			}
			p.ValidUntil = Earlier(p.ValidUntil, v.ValidUntil)
			p.PreferredUntil = Earlier(p.PreferredUntil, v.PreferredUntil)
		}
		if p.Usable(received) {
			next.Prefixes = append(next.Prefixes, p)
		}
	}
	slices.SortFunc(next.Prefixes, comparePrefix)
	return next
}

// Current returns a copy of a snapshot, including its floor after withdrawal.
func (r *Receiver[Origin]) Current(origin Origin, name string) Snapshot {
	return r.origins[origin][name].clone()
}

// Retain removes expired proofs and proofs whose authorization was revoked.
// The version floor survives removal. A nil predicate retains authorized paths
// until expiry.
func (r *Receiver[Origin]) Retain(origin Origin, name string, now time.Time, allow func(Prefix) bool) bool {
	byName := r.origins[origin]
	old := byName[name]
	next := old.clone()
	next.Prefixes = slices.DeleteFunc(next.Prefixes, func(p Prefix) bool {
		return !p.Usable(now) || allow != nil && !allow(p)
	})
	if len(old.Prefixes) == len(next.Prefixes) {
		return false
	}
	byName[name] = next
	return true
}

// Withdraw retires all proofs at this name while retaining the floor.
func (r *Receiver[Origin]) Withdraw(origin Origin, name string) bool {
	return r.Retain(origin, name, time.Time{}, func(Prefix) bool { return false })
}

// Forget releases an origin's floors. Call it only after the origin can no
// longer authenticate, such as after its session generation is retired.
func (r *Receiver[Origin]) Forget(origin Origin) { delete(r.origins, origin) }

// Usable returns the current verified snapshots by origin and expires elapsed
// proofs permanently. A returned snapshot can be edited independently.
func (r *Receiver[Origin]) Usable(now time.Time) map[Origin][]Snapshot {
	out := make(map[Origin][]Snapshot)
	for origin, byName := range r.origins {
		for _, name := range slices.Sorted(maps.Keys(byName)) {
			r.Retain(origin, name, now, nil)
			if s := byName[name]; len(s.Prefixes) > 0 {
				out[origin] = append(out[origin], s.clone())
			}
		}
	}
	return out
}

// Names returns the names whose version floors are retained for origin.
func (r *Receiver[Origin]) Names(origin Origin) []string {
	return slices.Sorted(maps.Keys(r.origins[origin]))
}

// Count reports the number of remembered snapshot names for the origin.
func (r *Receiver[Origin]) Count(origin Origin) int { return len(r.origins[origin]) }
