// Package prefixlease publishes complete, revocable sets of verified return
// paths. The application authenticates each origin, supplies grants, and
// checks the platform's effective forwarding state.
//
// # Publishing and receiving
//
// Use Assignment.Candidate to check an on-link assignment, VerifyReturn to
// check forwarding for a virtual address, and Witnesses and Prefix.Bind to
// turn a directed neighbor receipt into a member-specific path. Give a
// replaced interface a fresh Interface.Instance even when its name and index
// are reused.
//
// Call Publisher.SetGrants when policy changes, Publisher.Retain to retire
// evidence before a new lookup, and Publisher.Observe with the complete
// verified state. Send all returned snapshots in version order, including
// empty snapshots and updates returned with an observation error. Serialize
// publisher, receiver, and witness operations. Receiver floors are scoped
// to the authenticated origin and snapshot name, and survive withdrawals
// and expiry. Apply Count before accepting new names to enforce the
// application's per-origin limit. Call Receiver.Forget only after that
// origin generation is permanently unable to authenticate.
//
// On restart, use a new authenticated origin generation or set Publisher.Floor
// to at least the highest version previously sent by that origin, including
// withdrawals. A publisher panics if it needs a new version after exhausting
// the uint64 sequence. The receiver refuses expired proofs, including a replay
// attempting to revive a proof that has already expired at the receiver.
//
// # Lifetimes and encoding
//
// Call Encode at transmission and Decode at local receipt. Relays re-encode
// at each transmission so time spent in the relay's queue reduces the
// remaining lifetime. A lifetime of zero on the wire means infinity. A finite
// lifetime encodes one plus the remaining whole seconds, rounded down. Encode
// omits proofs with less than one whole second of validity.
//
// Package prefixleasetest holds the canonical body vectors; products that
// carry bodies in their own envelopes cite those instead of copying them.
//
// The transport supplies the name and authenticated origin. Numbers use
// minimal unsigned LEB128 and strings are prefixed by their byte length.
// A snapshot carries its version, interface name, index and instance,
// followed by proofs ordered by address family (IPv4 first), numeric network
// address, prefix length and member ID.
// Each proof carries its canonical network string, 32 authorization bytes,
// source string, member ID, proof version, preferred lifetime and valid
// lifetime. The source spellings are empty, manual, ra and dhcp.
//
// # Local continuity
//
// Publication.Binding identifies an observed interface incarnation within a
// publisher. For example, a renewal on the same interface keeps Binding,
// while reusing its index after replacement gets a new Binding. A receipt
// captured under the old Binding cannot authorize the new interface.
//
// Publication.Admits checks a signed version against the continuous range
// for a current proof. For example, a proof first published at version 5
// and renewed at version 7 can admit a still-valid signature from version 5
// while waiting for delivery of version 7. If that proof is withdrawn and
// returns at version 9, only versions from 9 onward can match its new
// continuity range. The application also checks the signature's deadline.//
// A provider whose set no longer fits withdraws it rather than sending a
// partial set: it publishes an empty snapshot with a new version and
// Snapshot.Limited naming the exceeded limits. More than MaxEntries proofs
// set LimitCount; a caller that measures the encoding against its transport
// budget sets LimitBytes on the Observation. Receivers treat the snapshot as
// a withdrawal, keep the version floor and can report the reason.
package prefixlease
