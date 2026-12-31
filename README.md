# dnsdata-go

DNS / DNSSEC primitives in pure Go.

A low-level DNS / DNSSEC protocol library — wire-format codec, zone parser,
DNSSEC signature verification and chain validation, and a range of resource
record types. Intended for building DNS tools, validators, custom resolvers,
and protocol experiments where direct control over wire-level details
matters more than a turnkey resolver API.

Crypto is built on `crypto/...` from the Go standard library only; no
dependency on `miekg/dns`.

Sibling implementations in TypeScript,
[`dnsdata-js`](https://github.com/shigeya/dnsdata-js), and in Rust,
[`dnsdata-rs`](https://github.com/shigeya/dnsdata-rs) (natively and in the
browser), are maintained in parallel with the same version numbers — see
[`docs/SIBLING.md`](docs/SIBLING.md). All descend from `wide-cpp-lib` (C++);
the Go and TypeScript ones share the `~/.dnsdata/` on-disk location.

## Status

v0.25.1 — full end-to-end DNSSEC chain validation with NSEC / NSEC3
negative-proof support, CNAME / DNAME chasing, and wildcard-synthesised
positive answer validation. DoH, DNS-over-TLS and plain UDP / TCP
transports, and a `dnsview` diagnostic command.
The default DoH provider order is **Cloudflare → Google → Quad9**
(see `resolver/doh` package doc for the rationale). Pre-release: API
surface may still change before v1.0. Primary consumer is
[`mailsec-probe`](https://github.com/shigeya/mailsec-probe) Phase 3.0;
co-designed with that consumer. See [`CHANGELOG.md`](CHANGELOG.md) for
per-release detail.

- **Validation.** `Verdict` is six-state: `secure | secure-nodata |
  secure-nxdomain | insecure | bogus | indeterminate`. `Result`
  additionally exposes `Aliases` (CNAME / DNAME hops), `Wildcard`
  (synthesis evidence) and, for Secure results, `Answer` (the validated
  RRset and the RRSIGs that verified it). RRSIG validity windows are
  enforced against the verifier's clock (`WithClock`).
- **Resolvers.** `resolver/doh` and `resolver/auth` return
  `resolver.Response{Records, AD, RCode}`. An optional `Cache`
  (`WithCache`, built-in `MemoryCache`) lets a batch run reuse root and
  TLD DNSKEY / DS rrsets, and `WithVerifiedSignatures` lets it compute the
  signatures over them once, with the same results.
- **Zones.** Master-file reader (lenient `ReadString` and strict
  `ReadStringStrict`), RFC 4034 §6 canonical output, RFC 3597 unknown
  types (`TYPE<n>`, `\# <len> <hex>`), and the extended RR handler set
  (TLSA, SMIMEA, SSHFP, OPENPGPKEY, CERT, URI, HINFO, RP, EUI48, EUI64,
  CSYNC, LOC, NAPTR, SVCB, HTTPS) plus an EDNS(0) OPT codec, reachable
  through the opt-in `zone.RegisterHandlers()` entrypoint.
- **Signing and offline validation.** `dnssec/signer` generates and
  loads keys, derives DS / trust anchors, builds the NSEC chain and
  signs a zone; `resolver/memory` serves signed zones as a
  `verifier.Resolver`, so a private root can be validated without the
  network.

Out of scope (tracked in `verifier/doc.go`): RFC 5011 trust-anchor
rollover.

## Layout

| Package | Purpose |
|---|---|
| `types/` | RR type / class / opcode / rcode / DNSSEC algorithm enums + string conversion |
| `wire/` | DNS wire-format codec — names (with compression), builder, message parser, per-type RDATA → presentation, query builder |
| `zone/` | zone file parser (lenient and strict), canonical output, `ResourceRecord` with pluggable RR-type handlers, RFC 3597 generic RDATA |
| `dnssec/` | DNSKEY / RRSIG / DS / NSEC / NSEC3 / NSEC3PARAM handlers, root trust anchors, chain operations |
| `dnssec/signer/` | key generation and loading, DS / trust-anchor derivation, NSEC chain, zone signing |
| `resolver/` | `Response{Records, AD, RCode}` shared by the clients below |
| `resolver/doh/` | RFC 8484 DoH client with Cloudflare / Google / Quad9 sequential failover |
| `resolver/auth/` | UDP / TCP plain-DNS client with TC fallback and multi-server failover |
| `resolver/memory/` | in-memory authority for signed zones, usable as `verifier.Resolver`, with fault injection |
| `verifier/` | DNSSEC chain-of-trust walker (`Validate(ctx, qname, qtype) → *Result`), optional `Cache` |
| `cmd/dnsview/` | diagnostic command: validates queries against one server and prints each `verifier.Result` as a JSON line |

## Quick start

```go
package main

import (
    "context"
    "encoding/json"
    "fmt"
    "os"

    "github.com/shigeya/dnsdata-go/resolver/doh"
    "github.com/shigeya/dnsdata-go/types"
    "github.com/shigeya/dnsdata-go/verifier"
)

func main() {
    client := doh.NewClient()
    v, err := verifier.NewVerifier(verifier.WithResolver(verifier.ResolverFunc(client.Resolve)))
    if err != nil {
        fmt.Fprintln(os.Stderr, err)
        os.Exit(1)
    }
    res, err := v.Validate(context.Background(), "example.com.", types.TypeA)
    if err != nil {
        fmt.Fprintln(os.Stderr, err)
        os.Exit(1)
    }
    _ = json.NewEncoder(os.Stdout).Encode(res)
}
```

### Command line

`dnsview` runs the verifier against one server and prints one JSON line
per query, `{"query":{"name","type"},"server","error"?,"result"}`, where
`result` is the `verifier.Result` as it marshals itself:

```sh
go install github.com/shigeya/dnsdata-go/cmd/dnsview@latest
dnsview -server 192.0.2.53 -type A,TXT example.com.
```

Queries go over UDP (sent up to three times, two seconds apart, when no
reply comes), retried over TCP on truncation. `-transport dot` sends
them over TLS instead (`-server` is `host` or `host:port`, port 853; the
certificate must match the host) and `-transport doh` over HTTPS
(`-server` is an `https://` URL); the line's `server` is the server as
normalised for its transport. `-anchors FILE`
replaces the built-in IANA root anchors, `-cd` sets the CD bit and
`-timeout` (default 10s) bounds each query. `-cut-discovery signer`
finds the zone cuts from the RRSIG signer names, asking for the DS at
the cuts only, instead of at every label (`label`, the default). The exit status is 1 when
any query could not be validated to completion, 2 on a usage error.

`-opkey` reads a validated TLSA answer (the form OPKEY is published in,
`draft-shigeya-dns-opkey`) as OPKEY RDATA and adds an `opkey` member
listing each record, whether it is usable and, if not, why. `-type`
then defaults to TLSA; give the full owner name:

```sh
dnsview -server 192.0.2.53 -opkey _issuer-key._op.example.com.
```

## Documentation

- [`DESIGN.md`](DESIGN.md) — API contract (mirrors mailsec-probe
  `DESIGN.md §16`), package responsibilities, roadmap.
- [`docs/SIBLING.md`](docs/SIBLING.md) — sibling-implementation model,
  cross-repo module mapping, drift policy.
- [`UPSTREAM_FEEDBACK.md`](UPSTREAM_FEEDBACK.md) — `UF-NNN` / `UP-NNN`
  cross-repo feedback log.
- [`CLAUDE.md`](CLAUDE.md) — operating notes for Claude Code.

## License

MIT — see [LICENSE](./LICENSE).

## Acknowledgements

The design, implementation, and documentation in this repository were
produced in collaboration with [Claude](https://www.anthropic.com/claude)
models (Claude Opus 4.6, 4.7, 4.8, 5 and 5.5, and Claude Fable 5) running
inside [Claude Code](https://www.anthropic.com/claude-code).
