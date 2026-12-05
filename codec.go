package prefixlease

import (
	"encoding/binary"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

// Encode serializes a snapshot at now. Finite lifetimes are rounded down to
// whole seconds and elapsed proofs are omitted. Encode again when retransmitting.
func Encode(s Snapshot, now time.Time) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	body := binary.AppendUvarint(nil, s.Version)
	body = appendString(body, s.Interface.Name)
	// Validate has already rejected negative indices.
	body = binary.AppendUvarint(body, uint64(s.Interface.Index&math.MaxInt))
	body = binary.AppendUvarint(body, s.Interface.Instance)
	body = binary.AppendUvarint(body, uint64(s.Limited))
	proofs := s.Prefixes
	if !slices.IsSortedFunc(proofs, comparePrefix) {
		proofs = slices.Clone(proofs)
		slices.SortFunc(proofs, comparePrefix)
	}
	for _, p := range proofs {
		valid := remaining(p.ValidUntil, now)
		if valid == 1 {
			continue
		}
		body = appendString(body, p.Network.String())
		body = append(body, p.Check[:]...)
		body = appendString(body, p.Source.String())
		body = binary.AppendUvarint(body, p.Member)
		body = binary.AppendUvarint(body, p.Version)
		body = binary.AppendUvarint(body, remaining(p.PreferredUntil, now))
		body = binary.AppendUvarint(body, valid)
	}
	return body, nil
}

func sourceNames() [SourceDHCP + 1]string {
	return [...]string{SourceUnknown: "", SourceManual: "manual", SourceRA: "ra", SourceDHCP: "dhcp"}
}

// String returns the source's wire spelling. SourceUnknown has an empty
// spelling. Unrecognized values are formatted as Source(n).
func (s Source) String() string {
	if s <= SourceDHCP {
		return sourceNames()[s]
	}
	return "Source(" + strconv.Itoa(int(s)) + ")"
}

func appendString(b []byte, s string) []byte {
	return append(binary.AppendUvarint(b, uint64(len(s))), s...)
}

// Zero encodes infinity. A finite number of seconds is offset by one.
func remaining(until, now time.Time) uint64 {
	if until.IsZero() {
		return 0
	}
	return uint64(max(0, until.Sub(now)/time.Second)) + 1
}

// Decode anchors relative lifetimes at the locally recorded receipt time. A
// relay should encode the decoded snapshot again at the next transmission.
func Decode(name string, body []byte, received time.Time) (Snapshot, error) {
	d := decoder{body: body}
	s, err := d.header(name)
	if err != nil {
		return Snapshot{}, err
	}
	for len(d.body) != 0 && !d.failed {
		if len(s.Prefixes) == MaxEntries {
			return Snapshot{}, EntryLimitError{Version: s.Version}
		}
		p, err := d.proof(received)
		if err != nil {
			return Snapshot{}, err
		}
		if n := len(s.Prefixes); n > 0 && comparePrefix(s.Prefixes[n-1], p) >= 0 {
			return Snapshot{}, FieldError{Field: "proof order"}
		}
		s.Prefixes = append(s.Prefixes, p)
	}
	if d.failed {
		return Snapshot{}, FieldError{Field: "encoding"}
	}
	if err := s.Validate(); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}

type decoder struct {
	body   []byte
	failed bool
}

func (d *decoder) header(name string) (Snapshot, error) {
	s := Snapshot{Name: name, Version: d.number()}
	s.Interface.Name = d.string()
	index := d.number()
	if index > math.MaxInt {
		return Snapshot{}, FieldError{Field: "interface index"}
	}
	s.Interface.Index = int(index)
	s.Interface.Instance = d.number()
	limited := d.number()
	flags := limited & uint64(limitMask)
	if flags != limited {
		return Snapshot{}, FieldError{Field: "limited"}
	}
	s.Limited = Limit(flags)
	return s, nil
}

func (d *decoder) proof(received time.Time) (Prefix, error) {
	text := d.string()
	network, err := netip.ParsePrefix(text)
	if err != nil || !canonicalNetwork(network) || network.String() != text {
		return Prefix{}, FieldError{Field: "network"}
	}
	p := Prefix{Network: network}
	copy(p.Check[:], d.take(uint64(len(p.Check))))
	names := sourceNames()
	source := slices.Index(names[:], d.string())
	if source < 0 || source > int(SourceDHCP) {
		return Prefix{}, FieldError{Field: "source"}
	}
	p.Source = Source(source)
	p.Member = d.number()
	p.Version = d.number()
	p.PreferredUntil = d.deadline(received)
	if len(d.body) == 0 || d.body[0] == 1 {
		return Prefix{}, FieldError{Field: "valid lifetime"}
	}
	p.ValidUntil = d.deadline(received)
	return p, nil
}

func (d *decoder) number() uint64 {
	const bitsPerVarintByte = 7
	v, n := binary.Uvarint(d.body)
	if n <= 0 || n != max(1, (bits.Len64(v)+bitsPerVarintByte-1)/bitsPerVarintByte) {
		d.failed = true
		return 0
	}
	d.body = d.body[n:]
	return v
}

func (d *decoder) take(n uint64) []byte {
	if n > uint64(len(d.body)) {
		d.failed = true
		return nil
	}
	part := d.body[:n]
	d.body = d.body[n:]
	return part
}

func (d *decoder) string() string { return string(d.take(d.number())) }

func (d *decoder) deadline(now time.Time) time.Time {
	n := d.number()
	if n == 0 {
		return time.Time{}
	}
	if n-1 > uint64(math.MaxInt64/int64(time.Second)) {
		d.failed = true
		return time.Time{}
	}
	return now.Add(time.Duration(n-1) * time.Second)
}
