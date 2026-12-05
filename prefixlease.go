package prefixlease

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// ErrInvalid identifies invalid input or a malformed encoding.
var ErrInvalid = errors.New("prefixlease: invalid input")

// FieldError identifies an invalid field or an invalid entry in a field.
type FieldError struct {
	// Field names the invalid field, including an entry index when available.
	Field string
}

// Error describes the invalid field.
func (e FieldError) Error() string { return "prefixlease: invalid " + e.Field }

// Unwrap returns ErrInvalid.
func (e FieldError) Unwrap() error { return ErrInvalid }

// Errors reports multiple invalid fields.
type Errors []FieldError

// Error describes all of the invalid fields.
func (e Errors) Error() string { return fmt.Sprintf("prefixlease: invalid fields %v", []FieldError(e)) }

// Unwrap returns the individual field errors.
func (e Errors) Unwrap() []error {
	fields := make([]error, len(e))
	for i, field := range e {
		fields[i] = field
	}
	return fields
}

// MaxEntries is the limit on the number of proofs in one encoded snapshot.
const MaxEntries = 512

// ErrEntryLimit identifies a snapshot with too many proofs. The concrete error
// is an [EntryLimitError] carrying the snapshot version.
var ErrEntryLimit = fmt.Errorf("prefixlease: too many proofs: %w", ErrInvalid)

// EntryLimitError reports a snapshot over [MaxEntries] together with its
// version, so a receiver can name the dropped version without the proofs.
type EntryLimitError struct {
	// Version is the version header of the refused snapshot.
	Version uint64
}

// Error describes the limit and the refused version.
func (e EntryLimitError) Error() string {
	return fmt.Sprintf("%v (version %d)", ErrEntryLimit, e.Version)
}

// Unwrap returns [ErrEntryLimit].
func (e EntryLimitError) Unwrap() error { return ErrEntryLimit }

// Interface identifies an observed instance. The observer must change Instance
// when an interface is replaced, even when the kernel reuses its name and index.
// Index zero means the interface is absent.
type Interface struct {
	// Name is the system interface name.
	Name string
	// Index is the system interface index.
	Index int
	// Instance distinguishes successive incarnations of an interface.
	Instance uint64
}

// Source identifies the observed address assignment method.
type Source uint8

const (
	// SourceUnknown means the assignment method is unknown.
	SourceUnknown Source = iota
	// SourceManual is a statically assigned prefix.
	SourceManual
	// SourceRA is a prefix learned from an IPv6 router advertisement.
	SourceRA
	// SourceDHCP is a prefix assigned by DHCP.
	SourceDHCP
)

// Prefix is one verified return path. The network is a canonical prefix.
// A zero deadline denotes infinite lifetime.
type Prefix struct {
	// PreferredUntil is the deadline for preferred use.
	PreferredUntil time.Time
	// ValidUntil is the deadline for all use.
	ValidUntil time.Time
	// Network is the verified subnet.
	Network netip.Prefix
	// Check is the application's authorization digest.
	Check [32]byte
	// Member identifies a bound member. Zero denotes an unbound path.
	Member uint64
	// Version is the last version that introduced or extended this proof.
	Version uint64
	// Source is the observed assignment method.
	Source Source
}

// Limit names the limits a provider exceeded when it withdrew a set.
type Limit uint8

const (
	// LimitCount reports more than MaxEntries proofs.
	LimitCount Limit = 1 << iota
	// LimitBytes reports an encoding over the transport's size budget.
	LimitBytes

	limitMask = LimitCount | LimitBytes
)

// Snapshot is a complete replacement for a named set of paths from one origin.
// The name is supplied by the enclosing transport and is excluded from its encoding.
type Snapshot struct {
	// Name identifies the set within its origin.
	Name string
	// Prefixes is the complete set of paths. An empty set withdraws the proofs.
	Prefixes []Prefix
	// Interface identifies the observed interface.
	Interface Interface
	// Version is the sequence number of this replacement.
	Version uint64
	// Limited is non-zero only on an empty snapshot: the provider withdrew
	// the set because it exceeded these limits. Receivers advance their
	// version floor as for any withdrawal.
	Limited Limit
}

// Earlier returns the earlier deadline, treating zero as infinity.
func Earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// Usable reports whether a proof remains valid at now.
func (p Prefix) Usable(now time.Time) bool {
	return p.ValidUntil.IsZero() || p.ValidUntil.After(now)
}

// Equal compares snapshots including the lifetimes of each proof.
func (s Snapshot) Equal(other Snapshot) bool {
	return s.Name == other.Name && s.Interface == other.Interface && s.Version == other.Version && s.Limited == other.Limited &&
		slices.EqualFunc(s.Prefixes, other.Prefixes, equalPrefix)
}

func (s Snapshot) clone() Snapshot {
	s.Prefixes = slices.Clone(s.Prefixes)
	return s
}

type prefixKey struct {
	network netip.Prefix
	member  uint64
}

func (p Prefix) key() prefixKey { return prefixKey{network: p.Network, member: p.Member} }

func sameProof(a, b Prefix) bool {
	return a.key() == b.key() && a.Source == b.Source && a.Check == b.Check
}

func equalPrefix(a, b Prefix) bool {
	return sameProof(a, b) && a.Version == b.Version && a.ValidUntil.Equal(b.ValidUntil) && a.PreferredUntil.Equal(b.PreferredUntil)
}

func comparePrefix(a, b Prefix) int {
	return cmp.Or(a.Network.Compare(b.Network), cmp.Compare(a.Member, b.Member))
}

func canonicalNetwork(n netip.Prefix) bool {
	return n.IsValid() && n.Addr().Zone() == "" && !n.Addr().Is4In6() && n == n.Masked()
}

func validPrefix(p Prefix) bool {
	return canonicalNetwork(p.Network) && p.Source <= SourceDHCP &&
		Earlier(p.PreferredUntil, p.ValidUntil).Equal(p.PreferredUntil)
}

// Validate checks the snapshot's structure, proof versions, and lifetime
// relationships. Proofs may appear in any order. Expiry is evaluated separately
// using the caller's clock.
func (s Snapshot) Validate() error {
	if len(s.Prefixes) > MaxEntries {
		return EntryLimitError{Version: s.Version}
	}
	if s.Name == "" || s.Version == 0 || !s.validInterface() {
		return FieldError{Field: "snapshot"}
	}
	if s.Limited&^limitMask != 0 || s.Limited != 0 && len(s.Prefixes) != 0 {
		return FieldError{Field: "limited"}
	}
	return s.validateProofs()
}

func (s Snapshot) validInterface() bool {
	return s.Interface.Name != "" && s.Interface.Index >= 0 && (s.Interface.Index != 0 || len(s.Prefixes) == 0)
}

func (s Snapshot) validateProofs() error {
	seen := make(map[prefixKey]struct{}, len(s.Prefixes))
	for _, p := range s.Prefixes {
		if _, exists := seen[p.key()]; exists || p.Version == 0 || p.Version > s.Version || !validPrefix(p) {
			return FieldError{Field: "prefixes"}
		}
		seen[p.key()] = struct{}{}
	}
	return nil
}
