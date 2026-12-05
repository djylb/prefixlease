package prefixlease_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/prefixlease"
)

const (
	floorName      = "floor"
	floorInterface = "eth2"
)

func TestPublisherWithdrawalAndIndexReuse(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	var p prefixlease.Publisher
	var r prefixlease.Receiver[string]
	grants := []prefixlease.Grant{{Name: floorName, Interface: floorInterface}}
	obs := prefixlease.Observation{Name: floorName, Interface: prefixlease.Interface{Name: floorInterface, Index: 9, Instance: 1}, Prefixes: []prefixlease.Prefix{{Network: netip.MustParsePrefix("fd00:1::/64"), Check: [32]byte{42}}}}
	p.SetGrants(grants, now, nil)
	first := observe(t, &p, obs, now)
	accept := func(s prefixlease.Snapshot) {
		t.Helper()
		if _, err := r.Accept("gateway-a", s, now); err != nil {
			t.Fatal(err)
		}
	}
	accept(first)
	accept(p.SetGrants(nil, now, nil)[0])
	accept(first)
	if len(r.Usable(now)) != 0 {
		t.Fatal("replay restored a withdrawn proof")
	}
	p.SetGrants(grants, now, nil)
	refreshed := observe(t, &p, obs, now)
	accept(refreshed)
	current := p.Current(obs.Name)
	if current.Admits(refreshed.Prefixes[0], first.Version, now) || !current.Admits(refreshed.Prefixes[0], refreshed.Version, now) {
		t.Fatal("identical re-grant inherited the retired continuity floor")
	}
	obs.Interface.Instance++
	replaced := observe(t, &p, obs, now)
	accept(replaced)
	if got, err := r.Accept("gateway-a", refreshed, now); err != nil || got != prefixlease.Stale {
		t.Fatalf("superseded interface accepted: %v, %v", got, err)
	}
	if v := p.Current(obs.Name); v.Binding == current.Binding || v.Admits(replaced.Prefixes[0], refreshed.Version, now) {
		t.Fatal("reused index inherited the previous interface proof")
	}
	if s := r.Usable(now)["gateway-a"][0]; !s.Equal(replaced) {
		t.Fatalf("receiver after replay: %+v", s)
	}
}

func TestCodecClockOffsetAndIndependentFamilies(t *testing.T) {
	t.Parallel()
	sender := time.Unix(100, 200_000_000)
	relay := time.Unix(800, 400_000_000)
	receiver := time.Unix(1500, 700_000_000)
	v4 := prefixlease.Prefix{Network: netip.MustParsePrefix("192.0.2.0/24"), Source: prefixlease.SourceDHCP, Version: 1, ValidUntil: sender.Add(3*time.Second + 100*time.Millisecond), PreferredUntil: sender.Add(time.Second)}
	v6 := prefixlease.Prefix{Network: netip.MustParsePrefix("fd00::/64"), Source: prefixlease.SourceRA, Version: 1}
	s := prefixlease.Snapshot{Name: floorName, Version: 1, Interface: prefixlease.Interface{Name: floorInterface, Index: 9, Instance: 20}, Prefixes: []prefixlease.Prefix{v4, v6}}
	forward := transfer(t, s, sender, relay)
	got := transfer(t, forward, relay.Add(1500*time.Millisecond), receiver)
	if len(got.Prefixes) != 2 || !got.Prefixes[0].ValidUntil.Equal(receiver.Add(time.Second)) || !got.Prefixes[0].PreferredUntil.Equal(receiver) {
		t.Fatalf("relayed lifetimes: %+v", got.Prefixes)
	}
	var r prefixlease.Receiver[int]
	if _, err := r.Accept(1, got, receiver); err != nil {
		t.Fatal(err)
	}
	replay := transfer(t, s, sender, receiver.Add(time.Second/2))
	if _, err := r.Accept(1, replay, receiver.Add(time.Second/2)); err != nil {
		t.Fatal(err)
	}
	if rows := r.Usable(receiver.Add(time.Second))[1]; len(rows) != 1 || len(rows[0].Prefixes) != 1 || rows[0].Prefixes[0] != v6 {
		t.Fatalf("IPv4 expiry should leave the IPv6 proof usable: %+v", rows)
	}
}

func transfer(t *testing.T, s prefixlease.Snapshot, from, to time.Time) prefixlease.Snapshot {
	t.Helper()
	body, err := prefixlease.Encode(s, from)
	if err != nil {
		t.Fatal(err)
	}
	got, err := prefixlease.Decode(s.Name, body, to)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestCodecRejectsInvalidProofs(t *testing.T) {
	t.Parallel()
	at := time.Unix(100, 0)
	s := prefixlease.Snapshot{Name: floorName, Version: 1, Interface: prefixlease.Interface{Name: floorInterface, Index: 9}, Prefixes: []prefixlease.Prefix{{Network: netip.MustParsePrefix("192.0.2.0/24"), Version: 1}}}
	body, err := prefixlease.Encode(s, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prefixlease.Decode(s.Name, body[:len(body)-1], at); !errors.Is(err, prefixlease.ErrInvalid) {
		t.Fatalf("truncated encoding: %v", err)
	}
	s.Prefixes = append(s.Prefixes, s.Prefixes[0])
	if _, err := prefixlease.Encode(s, at); !errors.Is(err, prefixlease.ErrInvalid) {
		t.Fatalf("duplicate proof: %v", err)
	}
	s.Prefixes = s.Prefixes[:1]
	s.Prefixes[0].Version++
	if _, err := prefixlease.Encode(s, at); !errors.Is(err, prefixlease.ErrInvalid) {
		t.Fatalf("impossible proof version: %v", err)
	}
}

func TestReturnEvidence(t *testing.T) {
	t.Parallel()
	at := time.Unix(100, 0)
	lan := netip.MustParsePrefix("192.0.2.0/24")
	iface := prefixlease.Interface{Name: floorInterface, Index: 9, Instance: 1}
	a := prefixlease.Assignment{Network: lan, Source: prefixlease.SourceDHCP, Valid: prefixlease.Lifetime{Known: true, Until: at.Add(time.Minute)}, Preferred: prefixlease.Lifetime{Known: true, Until: at.Add(time.Second * 20)}}
	redirect := prefixlease.Route{Prefix: netip.MustParsePrefix("192.0.2.128/25"), Index: 10, OnLink: true}
	if _, ok := a.Candidate(iface, []prefixlease.Route{redirect}, at); ok {
		t.Fatal("a more specific route bypasses the verified LAN")
	}
	proof, ok := a.Candidate(iface, nil, at)
	if !ok {
		t.Fatal("current assignment refused")
	}
	vip := netip.MustParseAddr("100.64.0.2")
	if !prefixlease.VerifyReturn(iface, lan, []netip.Addr{vip}, []netip.Addr{lan.Addr().Next()}, func(path prefixlease.ReturnPath) error {
		if path.Interface != iface || path.Virtual != vip || path.Target != lan.Addr().Next().Next() {
			t.Fatalf("wrong forwarding query: %+v", path)
		}
		return nil
	}) {
		t.Fatal("two-way route proof refused")
	}
	end := at.Add(time.Second * 10)
	if got, ok := proof.Bind(prefixlease.Receipt{Member: 1, Check: [32]byte{1}, ValidUntil: end, BindingUntil: at.Add(time.Minute)}, at); !ok || !got.ValidUntil.Equal(end) || !got.PreferredUntil.Equal(end) {
		t.Fatalf("member receipt: %+v, %v", got, ok)
	}
}

func TestWitnessesCannotRestoreCachedAuthorization(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	v4 := prefixlease.Witness{Address: netip.MustParsePrefix("192.0.2.10/24"), Peer: netip.MustParseAddr("192.0.2.1"), Index: 9, Binding: 3,
		Receipt: prefixlease.Receipt{Check: [32]byte{1}, Member: 2, ValidUntil: now.Add(time.Minute), BindingUntil: now.Add(5 * time.Second)}}
	v6 := prefixlease.Witness{Address: netip.MustParsePrefix("fd00::10/64"), Peer: netip.MustParseAddr("fe80::1"), Index: 9, Binding: 3,
		Receipt: prefixlease.Receipt{Check: [32]byte{2}, Member: 2, ValidUntil: now.Add(time.Minute)}}
	var witnesses prefixlease.Witnesses[string]
	paths := [2]prefixlease.Witness{v4, v6}
	witnesses.Update("port", prefixlease.WitnessUpdate{Paths: paths, Confirmed: v4.Address.Addr()}, now)
	witnesses.Update("port", prefixlease.WitnessUpdate{Paths: paths, Confirmed: v6.Address.Addr()}, now)
	witnesses.Retain(now.Add(5*time.Second), nil)
	v4.Receipt.BindingUntil = now.Add(time.Minute)
	paths[0] = v4
	if witnesses.Update("port", prefixlease.WitnessUpdate{Paths: paths}, now.Add(6*time.Second)) {
		t.Fatal("cached scope renewed a retired receipt")
	}
	var count int
	for _, w := range witnesses.All() {
		count++
		if w != v6 {
			t.Fatalf("an unrelated family lost its witness: %v", w)
		}
	}
	if count != 1 || !witnesses.Update("port", prefixlease.WitnessUpdate{Paths: paths, Confirmed: v4.Address.Addr()}, now.Add(6*time.Second)) {
		t.Fatal("fresh directed receipt did not restore the IPv4 proof")
	}
}

func observe(t *testing.T, p *prefixlease.Publisher, o prefixlease.Observation, now time.Time) prefixlease.Snapshot {
	t.Helper()
	updates, err := p.Observe([]prefixlease.Observation{o}, now)
	if err != nil || len(updates) != 1 {
		t.Fatalf("Observe got %v, %v", updates, err)
	}
	return updates[0]
}

func TestPublisherRestartAndObservationErrors(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	grant := prefixlease.Grant{Name: floorName, Interface: floorInterface}
	iface := prefixlease.Interface{Name: grant.Interface, Index: 3}
	proof := prefixlease.Prefix{Network: netip.MustParsePrefix("192.0.2.0/24")}
	o := prefixlease.Observation{Name: grant.Name, Interface: iface, Prefixes: []prefixlease.Prefix{proof}}
	var p prefixlease.Publisher
	p.SetGrants([]prefixlease.Grant{grant}, now, nil)
	initial := observe(t, &p, o, now)
	withdrawn := p.Withdraw()[0]

	restarted := prefixlease.Publisher{Floor: withdrawn.Version}
	restarted.SetGrants([]prefixlease.Grant{grant}, now, nil)
	restored := observe(t, &restarted, o, now)
	var r prefixlease.Receiver[string]
	for _, s := range []prefixlease.Snapshot{initial, withdrawn, restored} {
		if got, err := r.Accept("same-origin", s, now); got != prefixlease.Changed || err != nil {
			t.Fatalf("version %d after restart: %v, %v", s.Version, got, err)
		}
	}
	if restored.Version != withdrawn.Version+1 || restored.Prefixes[0].Version != restored.Version {
		t.Fatalf("unexpected restart version: %+v", restored)
	}
	checkObservationErrors(t, &restarted, o, now)
	if got, err := r.Accept("same-origin", prefixlease.Snapshot{}, now); got != prefixlease.Invalid || !errors.Is(err, prefixlease.ErrInvalid) {
		t.Fatalf("invalid snapshot: %v, %v", got, err)
	}
}

func checkObservationErrors(t *testing.T, p *prefixlease.Publisher, o prefixlease.Observation, now time.Time) {
	t.Helper()
	o.Prefixes = []prefixlease.Prefix{
		{Network: netip.MustParsePrefix("192.0.2.1/24")},
		{Network: netip.MustParsePrefix("fd00::/64")},
		{Network: netip.MustParsePrefix("fd00::/64")},
	}
	updates, err := p.Observe([]prefixlease.Observation{{Name: "unauthorized", Interface: o.Interface}, o}, now)
	var invalid prefixlease.Errors
	var field prefixlease.FieldError
	if !errors.As(err, &invalid) || len(invalid) != 3 || !errors.As(err, &field) || !errors.Is(err, prefixlease.ErrInvalid) {
		t.Fatalf("Observe errors: %v", err)
	}
	if len(updates) != 1 || len(updates[0].Prefixes) != 1 || updates[0].Prefixes[0].Network != o.Prefixes[1].Network {
		t.Fatalf("Observe updates: %+v", updates)
	}
}

func TestCodecCanonicalOrderAndFullMemberRange(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	s := prefixlease.Snapshot{Name: floorName, Version: 1, Interface: prefixlease.Interface{Name: floorInterface, Index: 1}}
	encode := func() []byte {
		t.Helper()
		body, err := prefixlease.Encode(s, now)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	header := encode()
	first := prefixlease.Prefix{Network: netip.MustParsePrefix("192.0.2.0/24"), Source: prefixlease.SourceManual, Version: 1}
	last := prefixlease.Prefix{Network: netip.MustParsePrefix("fd00::/64"), Source: prefixlease.SourceDHCP, Member: math.MaxUint64, Version: 1}
	s.Prefixes = []prefixlease.Prefix{last, first}
	body := encode()
	decoded, err := prefixlease.Decode(s.Name, body, now)
	if err != nil || len(decoded.Prefixes) != 2 || decoded.Prefixes[0] != first || decoded.Prefixes[1] != last || s.Prefixes[0] != last {
		t.Fatalf("round trip: %+v, %v", decoded, err)
	}
	s.Prefixes = []prefixlease.Prefix{first}
	firstBody := encode()[len(header):]
	s.Prefixes = []prefixlease.Prefix{last}
	lastBody := encode()[len(header):]
	if want := append(append(bytes.Clone(header), firstBody...), lastBody...); !bytes.Equal(body, want) {
		t.Fatalf("unexpected canonical encoding: %x, want %x", body, want)
	}
	outOfOrder := append(append(bytes.Clone(header), lastBody...), firstBody...)
	if _, err := prefixlease.Decode(s.Name, outOfOrder, now); !errors.Is(err, prefixlease.ErrInvalid) {
		t.Fatalf("out-of-order proofs: %v", err)
	}
	checkInvalidNetworks(t, s.Name, header, firstBody[1+len(first.Network.String()):], now)
}

func checkInvalidNetworks(t *testing.T, name string, header, proofTail []byte, now time.Time) {
	t.Helper()
	for _, text := range []string{"", "192.0.2.1/24", "FD00::/64", "fd00:0::/64", "::ffff:192.0.2.0/120", "fe80::%eth2/64"} {
		wire := append(binary.AppendUvarint(bytes.Clone(header), uint64(len(text))), text...)
		wire = append(wire, proofTail...)
		if _, err := prefixlease.Decode(name, wire, now); !errors.Is(err, prefixlease.ErrInvalid) {
			t.Errorf("network %q: %v", text, err)
		}
	}
}

func TestReturnEvidenceAddressForms(t *testing.T) {
	t.Parallel()
	v4 := netip.MustParsePrefix("192.0.2.0/24")
	v6 := netip.MustParsePrefix("fe80::/64")
	mapped := netip.MustParsePrefix("::ffff:192.0.2.0/120")
	if got := prefixlease.RouteSample(v4, []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1")}); got != v4.Addr().Next().Next() {
		t.Fatalf("mapped local address selected: %s", got)
	}
	if got := prefixlease.RouteSample(v6, []netip.Addr{netip.MustParseAddr("fe80::1%eth2")}); got != v6.Addr().Next().Next() {
		t.Fatalf("zoned local address selected: %s", got)
	}
	if got := prefixlease.RouteSample(mapped, nil); got.IsValid() {
		t.Fatalf("mapped network selected: %s", got)
	}
	iface := prefixlease.Interface{Name: floorInterface, Index: 1}
	for _, vip := range []netip.Addr{netip.MustParseAddr("fd00::1%eth2"), netip.MustParseAddr("::ffff:192.0.2.1")} {
		if prefixlease.VerifyReturn(iface, v6, []netip.Addr{vip}, nil, func(prefixlease.ReturnPath) error {
			t.Fatal("queried a route for an invalid VIP")
			return nil
		}) {
			t.Fatalf("VIP accepted: %s", vip)
		}
	}
}

func TestWitnessesRejectMappedPaths(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	var witnesses prefixlease.Witnesses[string]
	v4 := prefixlease.Witness{
		Address: netip.MustParsePrefix("192.0.2.10/24"), Peer: netip.MustParseAddr("192.0.2.1"), Index: 1, Binding: 1,
		Receipt: prefixlease.Receipt{Member: 1, Check: [32]byte{1}, ValidUntil: now.Add(time.Minute)},
	}
	mapped := v4
	mapped.Address = netip.MustParsePrefix("::ffff:192.0.2.10/120")
	mapped.Peer = netip.MustParseAddr("::ffff:192.0.2.1")
	if witnesses.Update("port", prefixlease.WitnessUpdate{Paths: [2]prefixlease.Witness{{}, mapped}, Confirmed: mapped.Address.Addr()}, now) {
		t.Fatal("mapped IPv4 stored as an IPv6 witness")
	}
	peer := v4
	peer.Address = netip.MustParsePrefix("fd00::10/64")
	peer.Peer = mapped.Peer
	if witnesses.Update("port", prefixlease.WitnessUpdate{Paths: [2]prefixlease.Witness{{}, peer}, Confirmed: peer.Address.Addr()}, now) {
		t.Fatal("mapped peer stored as an IPv6 witness")
	}
	if !witnesses.Update("port", prefixlease.WitnessUpdate{Paths: [2]prefixlease.Witness{v4}, Confirmed: mapped.Address.Addr()}, now) {
		t.Fatal("mapped confirmation did not match the native IPv4 path")
	}
}
