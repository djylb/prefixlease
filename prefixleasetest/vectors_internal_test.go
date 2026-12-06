package prefixleasetest

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/djylb/prefixlease"
)

//nolint:gochecknoglobals // test flags are registered at package scope
var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

const (
	received = 1731542400
	setName  = "home"
	limited  = "limited"
)

func lan0() prefixlease.Interface { return prefixlease.Interface{Name: "lan0", Index: 3, Instance: 1} }

func check() [32]byte {
	var c [32]byte
	for i := range c {
		c[i] = byte(0x20 + i)
	}
	return c
}

// header encodes a body header by hand, for bodies Encode refuses.
// The interface is lan0's.
func header(version, flags uint64) []byte {
	const name, index, instance = "lan0", 3, 1
	b := binary.AppendUvarint(nil, version)
	b = binary.AppendUvarint(b, uint64(len(name)))
	b = append(b, name...)
	b = binary.AppendUvarint(b, index)
	b = binary.AppendUvarint(b, instance)
	return binary.AppendUvarint(b, flags)
}

// build returns the vectors file the tests expect.
func build(t *testing.T) file {
	t.Helper()
	now := time.Unix(received, 0)
	proof := prefixlease.Prefix{
		Network: netip.MustParsePrefix("fd12:ab::/56"), Check: check(), Source: prefixlease.SourceRA, Version: 8,
		PreferredUntil: now.Add(30 * time.Second), ValidUntil: now.Add(60 * time.Second),
	}
	valid := []struct {
		name, doc string
		s         prefixlease.Snapshot
	}{
		{"proofs", "a set of one proof with finite lifetimes", prefixlease.Snapshot{Version: 9, Prefixes: []prefixlease.Prefix{proof}}},
		{"withdraw", "an empty set: the provider withdrew its proofs", prefixlease.Snapshot{Version: 10}},
		{"withdraw_limited_count", "an empty set withdrawn over the proof count limit (limited 1)", prefixlease.Snapshot{Version: 10, Limited: prefixlease.LimitCount}},
		{"withdraw_limited_bytes", "an empty set withdrawn over the transport's size budget (limited 2)", prefixlease.Snapshot{Version: 10, Limited: prefixlease.LimitBytes}},
		{"withdraw_limited_count_bytes", "an empty set withdrawn over both limits (limited 3)", prefixlease.Snapshot{Version: 10, Limited: prefixlease.LimitCount | prefixlease.LimitBytes}},
	}
	f := file{
		Doc: "prefixlease bodies. body = version, interface name (length-prefixed), index, instance, limited, then proofs; every number a minimal uvarint. " +
			"Decode each body under set at received: a vector with snapshot decodes to it and encodes back to body; one with field is rejected with that invalid field.",
		Received: received,
	}
	for _, v := range valid {
		v.s.Name, v.s.Interface = setName, lan0()
		body, err := prefixlease.Encode(v.s, now)
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		f.Vectors = append(f.Vectors, fileVector{Name: v.name, Doc: v.doc, SetName: v.s.Name, Body: hex.EncodeToString(body), Snapshot: toFile(v.s)})
	}
	proofs, err := prefixlease.Encode(prefixlease.Snapshot{Name: setName, Interface: lan0(), Version: 9, Prefixes: []prefixlease.Prefix{proof}}, now)
	if err != nil {
		t.Fatal(err)
	}
	limitedProofs := append(header(9, uint64(prefixlease.LimitCount)), proofs[len(header(9, 0)):]...)
	for _, r := range []struct {
		name, doc, field string
		body             []byte
	}{
		{"reject_unknown_limit", "an empty set whose limited flags carry an unknown bit (4)", limited, header(10, 4)},
		{"reject_unknown_limit_with_known", "known limit bits next to an unknown one (7)", limited, header(10, 7)},
		{"reject_limited_with_proofs", "a limited set that still carries a proof", limited, limitedProofs},
	} {
		f.Vectors = append(f.Vectors, fileVector{Name: r.name, Doc: r.doc, SetName: setName, Body: hex.EncodeToString(r.body), Field: r.field})
	}
	return f
}

func toFile(s prefixlease.Snapshot) *fileSnapshot {
	fs := &fileSnapshot{
		Interface: fileInterface{Name: s.Interface.Name, Index: s.Interface.Index, Instance: s.Interface.Instance},
		Version:   s.Version, Limited: uint8(s.Limited), Prefixes: []filePrefix{},
	}
	for _, p := range s.Prefixes {
		fs.Prefixes = append(fs.Prefixes, filePrefix{
			Network: p.Network.String(), Check: hex.EncodeToString(p.Check[:]), Source: p.Source.String(),
			Member: p.Member, Version: p.Version, PreferredUntil: unixOf(p.PreferredUntil), ValidUntil: unixOf(p.ValidUntil),
		})
	}
	return fs
}

func unixOf(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// The embedded file is the one the encoder produces; go test -update
// rewrites it.
func TestVectorsFile(t *testing.T) {
	t.Parallel()
	want, err := json.MarshalIndent(build(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *update {
		if err := os.WriteFile("testdata/vectors.json", want, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !bytes.Equal(vectorsJSON, want) {
		t.Fatal("testdata/vectors.json is stale; run go test -update")
	}
}
