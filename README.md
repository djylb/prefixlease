# prefixlease

Publish complete, revocable snapshots of network prefixes with verified return
paths. Publishers track interface incarnations and proof continuity. Receivers
remember version floors across withdrawals, reject expired proofs, and fence
replays that would restore retired proofs or extend existing leases.

Use `Assignment.Candidate` and `VerifyReturn` to check a local assignment and
its forwarding paths. Use `Witnesses` and `Prefix.Bind` to publish paths backed
by directed neighbor receipts. The application authenticates each origin and
provides its policy and forwarding checks.

See the [package documentation](https://pkg.go.dev/github.com/djylb/prefixlease)
for the publication, replay, and wire contracts. Run `go doc -all` to read the
same documentation from a checkout.
