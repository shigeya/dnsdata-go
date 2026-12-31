# dnsdata-go — Design

## 1. Overview

DNS / DNSSEC primitives and a chain-of-trust validator implemented in pure Go.

Lineage:

```
wide-cpp-lib (C++) → dnsdata-js (TypeScript) → dnsdata-go (Go)   ← here
```

`dnsdata-go` and [`dnsdata-js`](https://github.com/shigeya/dnsdata-js) are
now maintained as equal sibling implementations — see the README's
[Sibling implementation](./README.md#sibling-implementation) section for the
co-development model (originator tags, drift policy, cross-repo module
mapping).

- Module path: `github.com/shigeya/dnsdata-go`
- Crypto: Go standard library only (`crypto/rsa`, `crypto/ecdsa`,
  `crypto/ed25519`, `crypto/sha256`, …).
- Dependencies: **no** external DNS library such as `miekg/dns`. RR type codes
  are passed as raw `uint16`.
- Primary consumer:
  [`mailsec-probe`](https://github.com/shigeya/mailsec-probe) Phase 3.0.

## 2. Package layout (target)

| Package | Role | TS source |
|---|---|---|
| `types/` | Enums and string conversion for RR type / class / opcode / rcode / DNSSEC algorithm | `dns_type_table.ts` |
| `wire/` | DNS wire-format codec, `Builder` | `dns_wire.ts` + `dns_wire_util.ts` |
| `zone/` | Zone-file parser, RR canonicalisation | `dns_zone.ts` |
| `dnssec/` | DNSKEY / RRSIG / DS / NSEC / NSEC3 primitives, root trust anchors | `dnssec_rr.ts`, `dnssec_zone.ts`, `root_anchors.ts` |
| `resolver/doh/` | DoH client with sequential failover (Cloudflare / Google / Quad9) | (new) |
| `resolver/auth/` | Direct queries to authoritative name servers | (new) |
| `verifier/` | DNSSEC chain-of-trust walker | (new) |

## 3. Public API

```go
// Validate performs DNSSEC chain validation for qname/qtype.
func (v *Verifier) Validate(ctx context.Context, qname string, qtype uint16) (*Result, error)

type Result struct {
    Verdict        Verdict       // Secure | SecureNoData | SecureNXDomain | Insecure | Bogus | Indeterminate
    Chain          []ZoneStep    // per zone: DNSKEYs, DSDigests, SignedBy, Signatures []SigCheck
    InsecureAt     string        // zone where DS disappeared (Insecure verdict)
    InsecureReason string
    NegativeReason string        // proof behind SecureNoData / SecureNXDomain
    NegativeSOA    *NegativeSOA  // verified SOA of a secure negative answer
    BogusAt        string        // zone where validation failed (Bogus verdict)
    BogusReason    string
    ReasonCode     string        // machine-readable code for Bogus / Insecure; Err() maps it to a sentinel
    Evidence       Evidence      // raw DS / DNSKEY / RRSIG records
    Aliases        []AliasStep   // CNAME / DNAME hops
    Wildcard       *WildcardInfo // wildcard-synthesised positive answer
    Answer         *Answer       // validated RRset, Secure only
}

func (r *Result) Err() error

// Options: WithResolver (required), WithTrustAnchors, WithClock, WithCache,
// WithVerifiedSignatures, WithRegistry, WithStepHandler, WithCutDiscovery.
```

The detailed contract is in §4 (Requirements).

## 4. Requirements (mirror of mailsec-probe `DESIGN.md §16`)

The API contract that mailsec-probe (= the consumer) asks `dnsdata-go` to
honor. The source of truth is mailsec-probe DESIGN.md §16; this section
mirrors it (and dnsdata-js DESIGN.md §4 carries the TypeScript
translation) so it can serve as the co-design **north star**.

When this section changes, all three DESIGN.md files (mailsec-probe,
dnsdata-go, dnsdata-js) must be updated together.

### MUST

1. `Validate(ctx, qname, qtype) → (*Result, error)` is goroutine-safe
2. `Result.Verdict` is an enum of `Secure | SecureNoData | SecureNXDomain | Insecure | Bogus | Indeterminate` (v0.2.0 extended the original four-state set with two secure-negative states so callers can distinguish proven non-existence from "could not classify")
3. `Result.Chain` contains each zone's DNSKEY/DS tags and algorithms, the key that authenticated its DNSKEY rrset (`SignedBy`), and one RRSIG verification result per signature examined (`Signatures`: covered name and type, key tag, algorithm, signer, validity window, and `verified` / `expired` / `not-yet-valid` / `unsupported-algorithm` / `no-matching-key` / `invalid`); a Bogus chain ends with the step of the zone that failed
4. `Result.InsecureAt` / `Result.BogusAt` returns the failure point as a string
4a. `Result.InsecureReason` / `Result.BogusReason` explain the failure point in a short human-readable string; `Result.NegativeReason` does the same for `SecureNoData` / `SecureNXDomain` (which NSEC / NSEC3 records proved it) (v0.2.0). `Result.NegativeSOA` gives, for those two verdicts, the signature-verified SOA the negative answer carried (zone, TTL, MINIMUM) and the negative-caching TTL, the smaller of TTL and MINIMUM (RFC 2308 §5); nil without a verifiable SOA, which leaves the verdict unchanged (UP-025)
4b. `Result.Aliases` lists every CNAME / DNAME hop followed before the terminal name, each with the zone that signed it, the TTL of its alias record (`AliasStep.TTL`, UP-025) and its own verdict; the overall verdict is the worst of the hops (v0.2.0). A hop whose alias record was synthesised from a wildcard carries it in `AliasStep.Wildcard`, proven as in 4c (UP-024)
4c. `Result.Wildcard` is set when the positive answer was synthesised from a wildcard, with the wildcard owner, closest encloser and next closer whose non-existence was proven; the verdict stays `Secure` (v0.2.0)
4d. `Result.Answer` carries the validated RRset and the RRSIGs over it that verified, only when the verdict is `Secure` (after alias hops the terminal RRset; for a wildcard the synthesised one), so the caller acts on exactly what was validated (v0.7.0)
5. `Result.Evidence` carries the raw DS/DNSKEY/RRSIG data (forwarded into mailsec-probe Signals)
6. `context.Context` propagates cancel / deadline
7. The trust anchor source is caller-supplied (`WithTrustAnchors(*dnssec.RootAnchors)`, read from an `io.Reader` with `dnssec.ReadAnchors`); the built-in IANA root anchors are the default
8. DoH providers can be passed as a slice (default failover order: Cloudflare / Google / Quad9 — see `resolver/doh` package doc for the rationale)
9. There is a direct-to-authoritative-NS mode (to interoperate with mailsec-probe's `--dns-server`)
10. `Result` can be marshaled directly with `encoding/json`
11. `Verdict.String()` returns one of `"secure"` / `"secure-nodata"` / `"secure-nxdomain"` / `"insecure"` / `"bogus"` / `"indeterminate"` (the four pre-v0.2 strings are unchanged so consumers that only know those still work; consumers wanting fine-grained negative results route on the dash-separated new ones)
12. Errors are sentinels usable with `errors.Is`. `Validate` returns an error only when it cannot classify the query (`ErrConfig`, `ErrInvalidQName`, `ErrResolver`, `ErrChainTimeout`, `ErrVerifier`); a Bogus or Insecure verdict is a result, not an error. Such a result carries a machine-readable `Result.ReasonCode` (`no-ds`, `opt-out`, `ds-unsupported`, `ds-mismatch`, `no-dnskey`, `trust-anchor-mismatch`, `sig-expired`, `sig-invalid`, `unsupported-algorithm`, ...), and `Result.Err()` returns an error wrapping the matching sentinel (`ErrNoDS`, `ErrDSMismatch`, `ErrNoDNSKEY`, `ErrTrustAnchorMismatch`, `ErrSigExpired`, `ErrSigInvalid`, `ErrUnsupportedAlgo`, ...; a Bogus result also wraps `ErrBogus`)
12a. A DNS response with the TC bit set gives no verdict, whatever it carries, and is not cached: the DoH, DoT and auth clients take it as a failure of that server and try the next (the auth client first retries a truncated UDP reply over TCP), and when no server answers in full `Validate` returns `ErrResolver` (UF-024)

### SHOULD

13. A pluggable cache layer (`WithCache(c Cache)`) so root/TLD DNSKEY can be reused across a batch run
13a. Signatures that verified can be remembered across `Validate` calls (`WithVerifiedSignatures(*dnssec.VerifiedSignatures)`, which the caller creates and drops; off by default), so that a batch run makes the public-key computation for those its names share once. Every other check is made each time, and a signature remembered counts toward the limits, so the `Result` is the same with and without it, whatever was validated before. It holds signatures that verified only, at most 4,096, and none larger than DNSSEC allows (of more than 512 octets, or by a key of more than 1,027), which are computed each time; nothing but the verifier can add to it (UP-027)
14. Streamable verification steps (`WithStepHandler(func(StepEvent))`) for verbose logging; events are delivered synchronously on the calling goroutine and never after `Validate` returns
14a. Zone cuts can be found from the RRSIG signer names (`WithCutDiscovery(CutBySigner)`; the default `CutByLabel` asks for the DS at every label), so that the DS is asked for at the zone cuts only; the verdict and `Result.Chain` are the same as with the label walk, and a fallback to it is reported as a `cut-fallback` step (UP-026)
15. RR types accepted as `uint16` (compatible with miekg/dns)
16. Memory efficiency acceptable when validating 100 domains in parallel

### MAY (future)

17. Helper converters to `miekg/dns.RR` (ecosystem interop)
18. Aggressive negative caching with NSEC/NSEC3 (RFC 8198)
19. RFC 5011 automatic trust anchor updates

### MUST NOT

20. Call `os.Exit`
21. Produce side effects from `init()` (acquiring a logger, etc.)
22. Hold global state (multiple Verifiers must be independent). Each Verifier has its own RR handler registry (`WithRegistry`; by default one holding the DNSSEC handlers), so constructing a Verifier does not change the package-wide default registry
23. Write to the filesystem by default (only touch `~/.dnsdata/` — shared by dnsdata-go and dnsdata-js — when explicitly told to)
24. Write to stdout / stderr (the caller routes output to their logger of choice)

MUST NOT 20 (`os.Exit`) and 24 (stdout / stderr) are contracts of the
library packages; the commands under `cmd/` are programs, not library
code, and are outside their scope.

## 5. Porting policy

Code flows in both directions under the sibling model (see README's
[Sibling implementation](./README.md#sibling-implementation) section). The
rules below cover the dominant TS → Go case; symmetric rules apply when
porting Go-originated functionality back to TS.

- Port one TS function to one Go function (no opportunistic redesign).
- TS `RangeError` becomes a Go `error` return value, not a `panic`.
- TS `Uint8Array` becomes `[]byte`.
- Naming follows Go conventions (`OpCodeToString` exported, short parameter
  names).
- Specs are ported to Go `t.Run` table tests with the same inputs and expected
  outputs as the source.

When you notice a TS-side bug, robustness gap, or API-shape issue during
porting, record it in [`UPSTREAM_FEEDBACK.md`](./UPSTREAM_FEEDBACK.md) with a
`UF-NNN` ID. New functionality that originates in Go and should be
port-backed to TS is catalogued in the same file as `UP-NNN` entries.
Both flavours feed dnsdata-js issues / PRs.

## 6. Roadmap

Mirror of the schedule table in mailsec-probe `DESIGN.md §16`. The weekly
"actuals" below record what shipped in that week and are not updated; the
releases after them changed some of it (see the table at the end, the
changelog, and the package documentation for the current behaviour).

| Week | dnsdata-go side | mailsec-probe side |
|------|------------------|---------------------|
| Week 1 | repo bootstrap; minimal `types/`, `wire/` + tests (`zone/` slipped to Week 2) | (none) |
| Week 2 | `zone/`, full `dnssec/` (DNSKEY/RRSIG/DS/NSEC/NSEC3/anchors + chain ops), `resolver/doh/` | (none) |
| Week 3 | `verifier/chain.go` (chain walker), `resolver/auth/`, `v0.1.0` tag | implement `--dnssec-mode validate`, swap in `internal/probe/dnssec/`, regenerate goldens |
| Week 4 | NSEC / NSEC3 negative proofs → Insecure delegation classification | wire `Result.InsecureAt` / `InsecureReason` into Signals |
| Week 5 | Leaf NSEC / NSEC3 negative proofs (SecureNoData / SecureNXDomain), CNAME / DNAME chasing with worst-of verdict | wire `Result.NegativeReason` and `Result.Aliases` into Signals |
| Week 6 | Wildcard-synthesised positive answers — digest target reconstruction + next-closer non-existence proof, `Result.Wildcard` field | wire `Result.Wildcard` into Signals |

Week 1 actuals: `types/` and `wire/` shipped with tests at 100% line
coverage.

Week 2 actuals:

- `zone/` — RR base, master-file parser, RR-handler registry.
- `dnssec/` — root anchors (`AnchorDS` / `AnchorDNSKEY` + builtin
  KSK-2017 / KSK-2024); `DNSKey` with RFC 4034 Appendix B key-tag, RSA
  (PKCS#1 v1.5), ECDSA (P-256/P-384), Ed25519 sign + verify; `RRSig`
  with both YYYYMMDDhhmmss and epoch-second datetime parsing;
  `DS` + `VerifyDigest` (SHA-1 / SHA-256 / SHA-384); `NSEC` with type
  bitmap codec; `NSEC3` + `NSEC3PARAM` with base32hex decoding and
  RFC 5155 §5 hashing. `Zone` wraps `zone.Zone` with parent pointer,
  SEP set, RFC 4034 §6.2 canonical digest-target builder, and
  KSK/ZSK/CSK verification modes. Coverage 80.2%. Handler registration
  is opt-in via the exported `RegisterHandlers()` — no `init()` side
  effects per §4.21.
- `resolver/doh/` — RFC 8484 DoH client with provider failover (Google
  / Cloudflare / Quad9), EDNS(0) OPT with the DO bit, transport-only
  surface returning raw response bytes. Coverage 93.8%.

Week 3 actuals:

- `verifier/` — chain validator (`Validate(ctx, qname, qtype)`),
  four-state `Verdict`, `Result` with chain / evidence,
  `Resolver` interface for pluggable transport, pluggable `Cache`
  (`WithCache`) with built-in `MemoryCache` covering DESIGN.md SHOULD
  #13. Coverage 80.4%. Out of scope for v0.1.0 (tracked in
  `verifier/doc.go`): NSEC / NSEC3 negative proofs, CNAME / DNAME
  chasing, RFC 5011 trust-anchor rollover.
- `wire/` extensions — `BuildQuery` (shared by both transports),
  `ParseMessage` with compression-pointer-aware `ParseDomainName`,
  per-type `RDataToString` decoders for A, AAAA, NS, CNAME, PTR,
  DNAME, MX, TXT, SOA, SRV, CAA, DNSKEY, CDNSKEY, DS, CDS, RRSIG,
  NSEC, NSEC3, NSEC3PARAM (RFC 3597 §5 generic form for unknown
  types). Coverage 87.0%.
- `resolver/doh.Client.Resolve` — composes Query + ParseMessage +
  RDataToString + zone.NewResourceRecord. Plugs directly into
  `verifier.ResolverFunc(client.Resolve)`. Coverage 93.8%.
- `resolver/auth/` — UDP / TCP plain-DNS client. UDP-first with
  transparent TCP fallback on TC, multi-server fail-over,
  transaction-ID validation, configurable per-server timeout +
  context deadline (since v0.13.0: per-attempt timeout with UDP
  retransmission, UP-022). Same `Resolve` adapter shape as DoH so either
  transport drops into `verifier`. Coverage 83.5%.

Week 4 actuals:

- `dnssec/` — RFC 4034 §6.1 canonical name comparator
  (`CompareCanonicalNames` / `EqualCanonicalNames`); `NSEC.MatchesName`,
  `NSEC.CoversName` (with wrap-around at the zone-trailing record),
  `NSEC.ProvesNoData`, `NSEC.ProvesNoDS`; `NSEC3.CoversHash`,
  `NSEC3.HasOptOut`, `NSEC3.ProvesNoData`, `NSEC3.ProvesNoDS`, plus
  `OwnerHashFromName` that decodes the leftmost base32hex label of
  an NSEC3 owner name. Coverage 80.7%.
- `verifier/` —
  - Two new verdicts `SecureNoData` and `SecureNXDomain` with the
    six-state JSON contract documented in §4 MUST 2 and MUST 11
    above.
  - `verifier/negative.go::proveNoDS(parent, childName)` searches
    parent for a matching NSEC, a matching NSEC3 (hash equals
    H(childName)), or an opt-out NSEC3 covering H(childName); each
    candidate is signature-verified against the parent's keys
    before accepting the proof.
  - `verifier/leaf_negative.go::proveNoData / proveNXDomain` — leaf
    NODATA and NXDOMAIN classification. NSEC NXDOMAIN requires a
    qname-covering NSEC plus a wildcard-non-existence NSEC. NSEC3
    NXDOMAIN implements the RFC 5155 §8.4 three-record
    closest-encloser proof (CE match + next-closer cover +
    wildcard cover). Each candidate is signature-verified.
  - `verifier/chain.go::descendInto` — when `dsCount == 0`, calls
    `proveNoDS`. A successful proof returns `descendInsecure`,
    sets `Result.InsecureAt = childName`, and records the proof
    source in the new `Result.InsecureReason` field.
  - `verifier/chain.go::Validate` leaf step — when `added == 0`,
    consults `proveNoData` then `proveNXDomain`; a successful
    proof flips the verdict to `SecureNoData` or `SecureNXDomain`
    with details in the new `Result.NegativeReason` field.
    Coverage 83.1%.

Week 6 actuals:

- `dnssec/` — wildcard-aware digest target.
  - New canonical-name helpers `LabelCount(name)` and
    `LastNLabels(name, n)`.
  - `Zone.CreateDigestTarget` detects synthesis by comparing
    `rrsig.Labels` against `LabelCount(name)`. When fewer, it
    reconstructs the wildcard owner `*. + last-N-labels(name)` for
    the per-RR header instead of using the literal owner. This
    keeps wildcard handling internal to the dnssec layer; callers
    (signers and validators alike) see correct digests transparently.
- `verifier/wildcard.go` — synthesis detection and non-existence proof.
  - `detectWildcard(z, qname, qtype)` inspects RRSIGs at (qname,
    qtype). When `Labels < LabelCount(qname)` it returns a
    `WildcardInfo` describing the reconstructed wildcard owner,
    closest encloser, and next-closer name.
  - `proveQnameNonExistence(z, nextCloser)` accepts an NSEC whose
    range covers nextCloser or an NSEC3 whose range covers
    H(nextCloser); both must be signature-verified.
  - `resolveLeaf` after a successful positive verification: if
    detection fires AND non-existence proof succeeds, the verdict
    stays Secure with `Result.Wildcard` populated; otherwise the
    hop turns Bogus with a reason naming the missing proof.
  Coverage 82.6%.

Week 5 actuals:

- `verifier/` — CNAME / DNAME chasing on top of the existing chain
  walker.
  - `Validate` is now an outer loop over `validateOneHop`, capped at
    `MaxAliasHops = 10` and guarded by per-qname loop detection.
    Each alias-hop appends an `AliasStep` to `Result.Aliases` and
    contributes to the worst-of verdict.
  - `verifier/alias.go::tryCNAME` finds the CNAME rrset at qname in
    the current zone, verifies its RRSIG, and packages an
    [AliasStep]. Failure modes (missing target, bad signature)
    produce a Bogus hop instead of an error.
  - `verifier/alias.go::tryDNAME` walks qname's ancestors and finds
    the first DNAME that synthesises a rewrite per RFC 6672 §5.3.1.
    A signed DNAME and a correct synthesised target are both
    enforced before chasing.
  - `combineVerdicts` implements the worst-of policy:
    Bogus > Insecure > Indeterminate > Secure* with the
    secure-negative variants treated as equivalent to Secure for
    combine but preserved as the terminal output when nothing
    worse follows.
  Coverage 83.4%.

UP-001 (chain validator), UP-002 (parser + RData decoders), and
UP-003 (auth resolver) document the new public surface for
dnsdata-js port-back in `UPSTREAM_FEEDBACK.md`. UP-004 covers the
NSEC / NSEC3 proof primitives — these are new in dnsdata-go (no TS
equivalent existed) and are first candidates for forward-port into
dnsdata-js when negative-proof support lands there.

### After Week 6 (v0.3 and later)

The weekly schedule ended with Week 6. Later work shipped release by
release; [`CHANGELOG.md`](CHANGELOG.md) has the detail and
[`UPSTREAM_FEEDBACK.md`](UPSTREAM_FEEDBACK.md) the port-back status
(every entry below has landed in dnsdata-js).

| Release | dnsdata-go side | Tracking |
|---|---|---|
| v0.3.0 | Extended RR handlers (TLSA, SMIMEA, SSHFP, OPENPGPKEY, CERT, URI, HINFO, RP, EUI48, EUI64, CSYNC, LOC, NAPTR, SVCB, HTTPS) behind `zone.RegisterHandlers()`, EDNS(0) OPT codec in `wire/` | ported from dnsdata-js |
| v0.3.1 | DoH default provider order Cloudflare → Google → Quad9 | — |
| v0.4.0 | Pluggable verifier `Cache` with `MemoryCache` (§4 SHOULD #13) | UP-008 |
| v0.6.0 | `resolver.Response{Records, AD, RCode}`; non-zero RCODE is data, not an error (breaking) | UP-009 |
| v0.7.0 | RFC 3597 unknown types and shared round-trip vectors; strict zone reader; canonical output; `dnssec/signer`; `resolver/memory` with shared signed vectors; `Result.Answer`; RRSIG validity window enforced; RRSIG digest target ordered by RDATA alone | UP-010 – UP-015, UF-005, UF-006 |
| v0.8.0 | CD bit on queries; TLSA / SMIMEA / SVCB / HTTPS presented by type; `\DDD` escapes for TXT and CAA; NSEC3 signing and NSEC3 proofs from `resolver/memory`; `resolver/dot`; received RDATA signed as is (`zone.NewResourceRecordWithRData`); DNAME, alias and wildcard NODATA verdicts fixed | UP-016 – UP-019, UF-007 |
| v0.9.0 | `cmd/dnsview` diagnostic command: one JSON line per query with the `Result` as is; MUST NOT 20 / 24 scoped to the library packages | UP-020 |
| v0.9.1 | Security: a DNSKEY rrset verifies only under the exact KSK matched by the parent DS or a trust anchor (`AddTrustedKey`; `AddSEP` deprecated); a DNSKEY is taken only from its own DNSKEY answer | — |
| v0.10.0 | `Result.ReasonCode` / `Result.Err()`; `ZoneStep.Signatures` (per-RRSIG results); `WithStepHandler`; a handler `zone.Registry` per Verifier (`WithRegistry`), `NewVerifier` no longer registers globally; `ZoneStep.DSDigests` filled; MUST 4a – 4d added to the contract | — |
| v0.10.1 | `WithZoneHandlers` (the zone handlers in a Verifier's own registry, for answers without RDATA octets); the 0.10.0 migration note for zone handlers completed | — |
| v0.11.0 | NSEC next names and SVCB / HTTPS targets keep their case on the wire (RFC 6840 §5.1); `wire.DomainNameToWirePreserveCase`; a zone signed by BIND with mixed-case names in `testdata/bind/` | UF-008 |
| v0.12.0 | OPKEY RDATA (`draft-shigeya-dns-opkey-00`) on the TLSA codec: `zone.OPKEY` with `Usable` / `Check`, `NewOPKEY`, `DecodeOPKEYRData`, `OPKEYFromTLSA`, `MatchOPKEYSPKI`; `types.OPKEYType` (type value unallocated) | UP-021 |
| v0.13.0 | UDP retransmission in the auth client: `auth.WithUDPAttempts` / `DefaultUDPAttempts` (3), `WithTimeout` per attempt (`DefaultTimeout` 2s, was 5s per server), stray datagrams skipped, context bounds the whole query; `dnsview -opkey` | UP-022, UP-021 |
| v0.13.1 | `wire.RDataToString` checks RDATA bounds: a name past the end of its RDATA, or RDATA outside the message, is `ErrRData` instead of a panic or a misread name; shared vectors `testdata/rdata_bounds.json` | UF-009 |
| v0.14.0 | An empty, blank or root CNAME / DNAME target is Bogus (`alias-target-invalid`), as in dnsdata-js; `reasonCode` in the shared signed vectors; the OPKEY RR type (`types.OPKEYType` and the mnemonic) removed, OPKEY RDATA on TLSA kept | UF-010, UP-021 |
| v0.15.0 | Released with dnsdata-js 0.15.0 and the first release of dnsdata-rs. RRSIG evidence keyed by the covered type; each evidence value listed once; a DS RRset with no usable DS is Insecure (`no-ds`); a value its handler rejects does not encode; `NewRRSig` Labels per RFC 4034 §3.1.3; the caller's deadline on DoH / DoT is `ErrChainTimeout`; names presented and read with the RFC 1035 §5.1 escapes | UF-011 – UF-017 |
| v0.16.0 | Released with dnsdata-js and dnsdata-rs 0.16.0. `AliasStep.Wildcard` on a CNAME / DNAME hop synthesised from a wildcard; such a hop needs the next-closer-name proof (`wildcard-proof-missing`); two wildcard CNAME cases in the shared signed vectors | UP-024 |
| v0.17.0 | Released with dnsdata-js and dnsdata-rs 0.17.0. `Result.NegativeSOA` (the verified SOA of a secure negative answer and its RFC 2308 negative-caching TTL) and `AliasStep.TTL`; `resolver/memory` puts the apex SOA in negative answers; `negativeSoa` / `aliasTtls` in the shared signed vectors | UP-025 |
| v0.18.0 | Released with dnsdata-js and dnsdata-rs 0.18.0. The reason codes `opt-out` (an Opt-Out NSEC3 covers the delegation) and `ds-unsupported` (no DS is usable), both under `ErrNoDS`, apart from `no-ds` (a DS proven absent); `reasonCode` on the insecure case of the shared signed vectors | UF-019 |
| v0.19.0 | Released with dnsdata-js and dnsdata-rs 0.19.0. Opt-in zone-cut discovery from the RRSIG signer names (`WithCutDiscovery(CutBySigner)`): the DS is asked for at the zone cuts only, with a fallback to the label walk reported as a `cut-fallback` step; `dnsview -cut-discovery` | UP-026 |
| v0.20.0 | Released with dnsdata-js and dnsdata-rs 0.20.0. `dnsview -transport udp\|dot\|doh` validates against one DoT or DoH server as well as plain DNS; the library is unchanged | UP-023 |
| v0.21.0 | Security release, with dnsdata-js and dnsdata-rs 0.21.0. The verifier uses only the keys it verified, accepts in denial and wildcard proofs only the records that prove them, and reports what was signed; some answers get a different verdict | UF-020 – UF-023 |
| v0.22.0 | Security release, with dnsdata-js and dnsdata-rs 0.22.0. The work of one validation is limited: at most 3,000 signature checks (`sig-check-limit`) and 3,000 NSEC3 hashes, no NSEC3 with more than 50 iterations in a proof, and each answer judged by itself. A truncated response is an error, not a verdict, and the clients try the next server (MUST 12a); a DNSKEY that is not a zone key verifies no signature; queries of type DS and RRSIG, and names below a top-level domain that does not exist, get the right verdict | UF-024 – UF-032, UF-034, UF-035 |
| v0.23.0 | Released with dnsdata-js and dnsdata-rs 0.23.0. Signatures that verified can be remembered across `Validate` calls (`WithVerifiedSignatures`, opt-in), so that validating a number of names one after another computes each of them once; every `Result` is the same (SHOULD 13a) | UP-027 |
| v0.24.0 | Security release, with dnsdata-js and dnsdata-rs 0.24.0. A DNSKEY with the REVOKE flag verifies no signature, a DS RRset expanded from a wildcard needs its proof, and a nil clock is the system clock. Answers with uppercase letters in names held as octets, and with IPv4-mapped addresses, get the right verdict | UF-036 – UF-044 |
| v0.25.0 | Released with dnsdata-js and dnsdata-rs 0.25.0. Text that a record or a name cannot hold is refused, and the three read and write the same text for a record: SvcParam values are character-strings (RFC 9460), LOC, addresses, names, numbers at the limit of their field. Validation uses records of class IN only, compares the times of a signature as serial numbers, limits the TTL by that of the RRSIG, and does not depend on the order of the records of a denial. The zero value of `dnssec.SigStatus` is `SigInvalid` | UF-045 – UF-074 |
| v0.25.1 | Released with dnsdata-js and dnsdata-rs 0.25.1. Records in presentation form that the three did not read alike: a type that is not known in a CSYNC record is an error, and a NAPTR record over several lines is read in a file with CR LF. The validation of answers is that of v0.25.0 | UF-075 – UF-077 |

The DoH client (UP-007) shipped in v0.1.0 and its dnsdata-js port
landed with the dnsdata-js refactor.

Session handoff and ongoing notes live in `CLAUDE.md`.
