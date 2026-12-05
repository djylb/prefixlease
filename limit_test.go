package prefixlease_test

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/prefixlease"
)

const (
	lanName      = "lan"
	lanInterface = "eth0"
)

func TestLimitedWithdrawal(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	var p prefixlease.Publisher
	var r prefixlease.Receiver[string]
	p.SetGrants([]prefixlease.Grant{{Name: lanName, Interface: lanInterface}}, now, nil)
	iface := prefixlease.Interface{Name: lanInterface, Index: 3, Instance: 1}
	one := []prefixlease.Prefix{{Network: netip.MustParsePrefix("fd00:9::/64"), Check: [32]byte{1}}}
	first := observe(t, &p, prefixlease.Observation{Name: lanName, Interface: iface, Prefixes: one}, now)
	if _, err := r.Accept("o", first, now); err != nil {
		t.Fatal(err)
	}

	// Too many proofs: a count-limited withdrawal, not an input error.
	many := make([]prefixlease.Prefix, prefixlease.MaxEntries+1)
	for i := range many {
		many[i] = prefixlease.Prefix{Network: netip.MustParsePrefix(fmt.Sprintf("fd00:%x::/64", i+16)), Check: [32]byte{2}}
	}
	limited := observe(t, &p, prefixlease.Observation{Name: lanName, Interface: iface, Prefixes: many}, now)
	if limited.Limited != prefixlease.LimitCount || len(limited.Prefixes) != 0 || limited.Version <= first.Version {
		t.Fatalf("count-limited snapshot: %+v", limited)
	}

	// The reason survives the codec and the receiver.
	checkLimitedWithdrawal(t, &r, first, limited, now)

	// The caller reports a byte limit; both kinds may be set.
	both := observe(t, &p, prefixlease.Observation{Name: lanName, Interface: iface, Prefixes: many, Limited: prefixlease.LimitBytes}, now)
	if both.Limited != prefixlease.LimitCount|prefixlease.LimitBytes {
		t.Fatalf("both limits: %+v", both)
	}

	// Back within limits: a new version without a reason.
	back := observe(t, &p, prefixlease.Observation{Name: lanName, Interface: iface, Prefixes: one}, now)
	if back.Limited != 0 || len(back.Prefixes) != 1 || back.Version <= both.Version {
		t.Fatalf("recovered snapshot: %+v", back)
	}
}

func checkLimitedWithdrawal(t *testing.T, r *prefixlease.Receiver[string], first, limited prefixlease.Snapshot, now time.Time) {
	t.Helper()
	got := transfer(t, limited, now, now)
	if got.Name != lanName || !got.Equal(limited) {
		t.Fatalf("decoded snapshot: %+v", got)
	}
	if _, err := r.Accept("o", got, now); err != nil {
		t.Fatal(err)
	}
	if len(r.Usable(now)) != 0 {
		t.Fatal("limited withdrawal left proofs usable")
	}
	if a, err := r.Accept("o", first, now); err != nil || a != prefixlease.Stale {
		t.Fatalf("older snapshot replayed after a limited withdrawal: %v, %v", a, err)
	}
}

func TestLimitedValidation(t *testing.T) {
	t.Parallel()
	base := prefixlease.Snapshot{Name: lanName, Version: 2, Interface: prefixlease.Interface{Name: lanInterface, Index: 1}}
	bad := base
	bad.Limited = 1 << 6
	if bad.Validate() == nil {
		t.Fatal("unknown limit bit accepted")
	}
	withProofs := base
	withProofs.Limited = prefixlease.LimitCount
	withProofs.Prefixes = []prefixlease.Prefix{{Network: netip.MustParsePrefix("fd00:1::/64"), Version: 1, Member: 1}}
	if withProofs.Validate() == nil {
		t.Fatal("limited snapshot with proofs accepted")
	}
	body, err := prefixlease.Encode(base, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt the limit field: version, name, index, instance, limited.
	i := 1 + 1 + len(lanInterface) + 1 + 1
	body[i] = 1 << 6
	if _, err := prefixlease.Decode(lanName, body, time.Unix(0, 0)); err == nil {
		t.Fatal("decoder accepted an unknown limit bit")
	}
	var p prefixlease.Publisher
	p.SetGrants([]prefixlease.Grant{{Name: lanName, Interface: lanInterface}}, time.Unix(0, 0), nil)
	if _, err := p.Observe([]prefixlease.Observation{{Name: lanName, Interface: base.Interface, Limited: 1 << 6}}, time.Unix(0, 0)); err == nil {
		t.Fatal("publisher accepted an unknown limit bit")
	}
}

func TestEntryLimitReportsVersion(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	s := prefixlease.Snapshot{Name: lanName, Version: 7, Interface: prefixlease.Interface{Name: lanInterface, Index: 1}}
	for i := range prefixlease.MaxEntries + 1 {
		s.Prefixes = append(s.Prefixes, prefixlease.Prefix{Network: netip.MustParsePrefix(fmt.Sprintf("fd00:%x::/64", i)), Version: 1})
	}
	var limit prefixlease.EntryLimitError
	if err := s.Validate(); !errors.As(err, &limit) || limit.Version != 7 || !errors.Is(err, prefixlease.ErrInvalid) {
		t.Fatalf("validate: %v", err)
	}
	// Splice one more encoded proof onto a full body.
	last := s.Prefixes[prefixlease.MaxEntries]
	full := s
	full.Prefixes = s.Prefixes[:prefixlease.MaxEntries]
	body, err := prefixlease.Encode(full, now)
	if err != nil {
		t.Fatal(err)
	}
	empty, one := s, s
	empty.Prefixes, one.Prefixes = nil, []prefixlease.Prefix{last}
	head, _ := prefixlease.Encode(empty, now)
	tail, err := prefixlease.Encode(one, now)
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, tail[len(head):]...)
	limit = prefixlease.EntryLimitError{}
	if _, err := prefixlease.Decode(lanName, body, now); !errors.As(err, &limit) || limit.Version != 7 || !errors.Is(err, prefixlease.ErrEntryLimit) {
		t.Fatalf("decode: %v", err)
	}
}
