// Package prefixleasetest provides the canonical body vectors of the
// prefixlease encoding, for conformance tests of other implementations and
// for products that carry the bodies in their own envelopes and must cite
// these instead of keeping their own copies.
//
// The vectors live in testdata/vectors.json, which this package embeds; the
// prefixlease tests check every vector against Encode and Decode.
package prefixleasetest

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/prefixlease"
)

//go:embed testdata/vectors.json
var vectorsJSON []byte

var errVector = errors.New("prefixleasetest: invalid vector")

// A Vector is one encoded body and what decoding it yields.
type Vector struct {
	// Received is the receipt time the body is decoded at and the time it
	// was encoded at; lifetimes on the wire are relative to it.
	Received time.Time
	// Name identifies the vector.
	Name string
	// Doc says what the vector covers.
	Doc string
	// SetName is the name Decode is given: the key the enclosing transport
	// carries the body under.
	SetName string
	// Field is empty for a valid body. For a rejected one it is the
	// [prefixlease.FieldError] field Decode reports.
	Field string
	// Body is the encoded body.
	Body []byte
	// Snapshot is the decoded snapshot of a valid body, which encodes back
	// to Body at Received; zero for a rejected one.
	Snapshot prefixlease.Snapshot
}

// Vectors returns the vectors, in file order. Each call returns new values.
func Vectors() []Vector {
	vs, err := parse(vectorsJSON)
	if err != nil {
		panic(err) // the embedded file is checked by the package tests
	}
	return vs
}

// Lookup returns the vector called name.
func Lookup(name string) (Vector, bool) {
	vs := Vectors()
	i := slices.IndexFunc(vs, func(v Vector) bool { return v.Name == name })
	if i < 0 {
		return Vector{}, false
	}
	return vs[i], true
}

// file is the JSON form of testdata/vectors.json. Times are Unix seconds,
// zero for no deadline; byte strings are hex.
type file struct { //nolint:govet // field order is the JSON key order
	Doc      string       `json:"doc"`
	Received int64        `json:"received"`
	Vectors  []fileVector `json:"vectors"`
}

// fileVector is the JSON form of a Vector.
type fileVector struct { //nolint:govet // field order is the JSON key order
	Name     string        `json:"name"`
	Doc      string        `json:"doc"`
	SetName  string        `json:"set"`
	Body     string        `json:"body"`
	Field    string        `json:"field,omitempty"`
	Snapshot *fileSnapshot `json:"snapshot,omitempty"`
}

// fileSnapshot is the JSON form of a decoded snapshot.
type fileSnapshot struct { //nolint:govet // field order is the JSON key order
	Version   uint64        `json:"version"`
	Interface fileInterface `json:"interface"`
	Limited   uint8         `json:"limited"`
	Prefixes  []filePrefix  `json:"prefixes"`
}

// fileInterface is the JSON form of a prefixlease.Interface.
type fileInterface struct {
	Name     string `json:"name"`
	Index    int    `json:"index"`
	Instance uint64 `json:"instance"`
}

// filePrefix is the JSON form of a prefixlease.Prefix.
type filePrefix struct {
	Network        string `json:"network"`
	Check          string `json:"check"`
	Source         string `json:"source"`
	Member         uint64 `json:"member"`
	Version        uint64 `json:"version"`
	PreferredUntil int64  `json:"preferred"`
	ValidUntil     int64  `json:"valid"`
}

func parse(b []byte) ([]Vector, error) {
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("prefixleasetest: %w", err)
	}
	received := time.Unix(f.Received, 0)
	out := make([]Vector, 0, len(f.Vectors))
	for _, fv := range f.Vectors {
		body, err := hex.DecodeString(fv.Body)
		if err != nil {
			return nil, fmt.Errorf("prefixleasetest: %s body: %w", fv.Name, err)
		}
		v := Vector{Received: received, Name: fv.Name, Doc: fv.Doc, SetName: fv.SetName, Field: fv.Field, Body: body}
		if fv.Snapshot != nil {
			if v.Snapshot, err = fv.Snapshot.snapshot(fv.SetName); err != nil {
				return nil, fmt.Errorf("prefixleasetest: %s: %w", fv.Name, err)
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func (fs *fileSnapshot) snapshot(name string) (prefixlease.Snapshot, error) {
	s := prefixlease.Snapshot{
		Name:      name,
		Interface: prefixlease.Interface{Name: fs.Interface.Name, Index: fs.Interface.Index, Instance: fs.Interface.Instance},
		Version:   fs.Version,
		Limited:   prefixlease.Limit(fs.Limited),
	}
	for _, fp := range fs.Prefixes {
		network, err := netip.ParsePrefix(fp.Network)
		if err != nil {
			return s, fmt.Errorf("%w: %w", errVector, err)
		}
		check, err := hex.DecodeString(fp.Check)
		if err != nil || len(check) != 32 {
			return s, fmt.Errorf("%w: check %q", errVector, fp.Check)
		}
		source, err := parseSource(fp.Source)
		if err != nil {
			return s, err
		}
		s.Prefixes = append(s.Prefixes, prefixlease.Prefix{
			Network: network, Check: [32]byte(check), Source: source, Member: fp.Member, Version: fp.Version,
			PreferredUntil: unixOrZero(fp.PreferredUntil), ValidUntil: unixOrZero(fp.ValidUntil),
		})
	}
	return s, nil
}

func parseSource(name string) (prefixlease.Source, error) {
	for s := prefixlease.SourceUnknown; s <= prefixlease.SourceDHCP; s++ {
		if s.String() == name {
			return s, nil
		}
	}
	return 0, fmt.Errorf("%w: source %q", errVector, name)
}

func unixOrZero(sec int64) time.Time {
	if sec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}
