# UPSTREAM_FEEDBACK.md

The Go-side catalogue of the Go ↔ TS feedback channel for the
[`dnsdata-go`](https://github.com/shigeya/dnsdata-go) ↔
[`dnsdata-js`](https://github.com/shigeya/dnsdata-js) sibling
implementations. See the
[Sibling implementation](./README.md#sibling-implementation) section of
README.md for the underlying model: both repos are first-class, neither is
permanently "upstream", and either side may originate a new feature or
surface a bug fix.

The file name is retained for backward link compatibility (existing
`UF-NNN` / `UP-NNN` references in commit messages, tests, and code
comments). Under the sibling model, the word "upstream" in `fixed-upstream`
simply means "the repo on the other side of this channel" — `dnsdata-js`
from here, `dnsdata-go` from there.

This file lists items observed from the **Go side** that should land in
**TS**. Items observed in the opposite direction (TS → Go) are filed as
issues directly on the dnsdata-go repo until a mirror catalogue exists in
dnsdata-js.

There are two flavours of entry:

- **UF-NNN — Feedback** items report bugs / robustness gaps / API-shape problems
  in the existing TS source that the Go side does not share. Once an item
  reaches `fixed-upstream`, the corresponding Go-side deviation comment may be
  removed.
- **UP-NNN — Proposals** items describe **new functionality** that originated
  in `dnsdata-go` and does **not** yet exist in TS. They are roadmap notes for
  porting the new surface back, not bug reports. Status meanings are slightly
  different for proposals (see legend below).

Each item is intended to be transcribed into a dnsdata-js issue / PR /
DESIGN.md change.

[`dnsdata-rs`](https://github.com/shigeya/dnsdata-rs) is the third
sibling. It is ported from dnsdata-go until its feature set catches up, so
this file is the shared catalogue of all three: a fix or feature found in
any of them is filed here, and the decision for the other two is recorded
with it. The `go`, `js` and `rs` columns say where the item is in each
repository: the first release tag that contains it, `main` (on the main
branch, not yet released), `—` (not there: the area is not ported, a
proposal not taken up yet, or a fault that repository does not have), or
`pending` (decided, not done). For items
that dnsdata-go had right from the start, the `go` column is the first
release with that code. dnsdata-js was first tagged at v0.4.0, so earlier
work shows as v0.4.0.

## Summary — UF (feedback / fixes)

| ID | Description | TS source | Type | Status | go | js | rs |
|---|---|---|---|---|---|---|---|
| [UF-001](#uf-001) | `domain_name2wire`'s `\| 0x20` lowercase corrupts the underscore byte (0x5F → 0x7F) | `dns_wire.ts:16` | bug | [fixed-upstream (#11)](https://github.com/shigeya/dnsdata-js/pull/11) | v0.1.0 | v0.4.0 | main |
| [UF-002](#uf-002) | No label / name length validation | `dns_wire.ts:1-32` | robustness | [fixed-upstream (#14)](https://github.com/shigeya/dnsdata-js/pull/14) | v0.1.0 | v0.4.0 | main |
| [UF-003](#uf-003) | Unknown enum inputs throw bare `RangeError`; no typed classification | `dns_type_table.ts:18,31,59,86,…` | api-shape | [fixed-upstream (#16)](https://github.com/shigeya/dnsdata-js/pull/16) | v0.1.0 | v0.4.0 | main |
| [UF-004](#uf-004) | `ResourceRecord.get_wire_body` silently emits nothing when RDATA parse fails | `dns_zone.ts:175-295` | robustness | [fixed-upstream (#15)](https://github.com/shigeya/dnsdata-js/pull/15) | v0.1.0 | v0.4.0 | main |
| [UF-005](#uf-005) | RRSIG digest target sorts RRset members with their RDLENGTH prefix and keeps duplicates; RFC 4034 §6.3 orders by RDATA alone and removes duplicates | `dnssec/dnssec_zone.ts:98-105` | bug | fixed-upstream (dnsdata-js `4dffc7a`) | v0.7.0 | v0.7.0 | main |
| [UF-006](#uf-006) | RRSIG inception / expiration never checked; an expired signature validates | `dnssec/dnssec_zone.ts`, `verifier/` | bug | fixed-upstream (dnsdata-js `4dffc7a`) | v0.7.0 | v0.7.0 | main |
| [UF-007](#uf-007) | DNAME answers and alias answers from recursive resolvers are Bogus; wildcard NODATA and empty non-terminals are not proven as NODATA | `verifier/chain.ts:272,363`, `verifier/leaf_negative.ts` | bug | fixed-upstream (dnsdata-js `110e51e`) | v0.8.0 | v0.8.0 | main |
| [UF-008](#uf-008) | NSEC next names and SVCB / HTTPS targets are lowercased on the wire, though neither type is on the RFC 4034 §6.2 list (RFC 6840 §5.1); signatures made by other signers over mixed-case names fail | `dnssec/nsec.ts:169`, `zone/rr/svcb_rr.ts:220`, `wire/rdata_svcb.ts:81` | bug | fixed-upstream (dnsdata-js `ec3bb61`) | v0.11.0 | v0.11.0 | main |
| [UF-009](#uf-009) | `rdata_to_string` reads a name in RDATA past the end of the RDATA (NS / CNAME / PTR / DNAME, MX, SRV, NSEC) and slices the message without checking that the RDATA lies within it; Go panicked (NSEC next name, and RRSIG / SOA / NSEC with RDATA past the message), TS returns a wrong value or throws `RangeError` | `wire/rdata_decoder.ts:117-322` | bug | fixed-upstream (dnsdata-js `5b43e83`) | v0.13.1 | v0.11.1 | main |
| [UF-010](#uf-010) | The "CNAME / DNAME target is empty" check never fires in Go (and dnsdata-rs): `normalizeQName("")` returns `"."`, so an empty target is chased as the root. dnsdata-js also rejects `"."`, so the siblings disagree | `verifier/alias.ts:29-31,66-68` (already rejects) | bug | fixed-upstream (dnsdata-js `54d4059`) | v0.14.0 | v0.14.0 | main |
| [UF-011](#uf-011) | `Result.Evidence` lists the same DNSKEY / DS / RRSIG value more than once: again for every alias hop, and when two answers carry the same record (one NSEC3 denying DS at two names) | `verifier/chain.ts:458-463,501` | bug | fixed-upstream (dnsdata-js `f3235f6`) | main | main | main |
| [UF-012](#uf-012) | The key of an RRSIG in `Evidence.RRSIGs` is `<owner>/<query type>`, not the type the RRSIG covers (an NSEC's RRSIG under `…/DS`, a CNAME's under `…/A`). Fixed: the key names the covered type, which changes JSON keys | `verifier/chain.ts:461-463` | api-shape | fixed-upstream (dnsdata-js `f75801e`) | main | main | main |
| [UF-013](#uf-013) | A DNSKEY / CDNSKEY / DS / CDS / NSEC3 value whose key, digest or next hashed owner is empty (as the decoder presents such RDATA) encodes to no RDATA at all instead of failing; the same for any type whose registered handler rejects the value | `zone/dns_zone.ts` (`get_wire_body`); `dnssec/dnskey.ts`, `dnssec/ds.ts` | robustness | fixed in Go and rs; dnsdata-js now rejects the empty key / digest too (`1f795cb`) | main | main | main |
| [UF-014](#uf-014) | Domain names are presented without the RFC 1035 §5.1 escapes and read without them, so a label holding white space or `.` changes on decode → encode (and in dnsdata-rs every octet above 0x7f, which becomes U+FFFD; dnsdata-js also 0xa0). Fixed: names are presented and read with the escapes, which changes presentation and JSON values of such names | `wire/dns_wire.ts` (`parse_domain_name`, `encode_domain_name`) | bug | fixed in Go, dnsdata-js and dnsdata-rs | main | main | main |
| [UF-015](#uf-015) | A DoH or DoT query cut short by the caller's context deadline is reported by the verifier as `ErrResolver`, not `ErrChainTimeout`: the clients kept the context's error out of the chain | `verifier/chain.ts` (`load_records`; not affected) | bug | fixed in Go; dnsdata-js and dnsdata-rs not affected (js pins it in a test) | main | — | — |
| [UF-016](#uf-016) | `NewRRSig` (and `Zone.SignRR`) set the RRSIG Labels to the number of dots: one too many for the root and for a wildcard owner, so an RRSIG made at `*.example.` did not verify the answers synthesised from it (RFC 4034 §3.1.3) | `dnssec/rrsig.ts` (signing constructor) | bug | fixed in Go and dnsdata-js; dnsdata-rs not affected | main | main | — |
| [UF-017](#uf-017) | A delegation whose DS RRset holds no DS with an implemented algorithm and digest type is Bogus (`ds-mismatch`, or an unsupported-algorithm error for an Ed448 DS) instead of Insecure (RFC 4035 §5.2, RFC 6840 §5.2). Fixed narrowly: Insecure `no-ds` only when no DS is usable | `verifier/chain.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | main | main | main |
| [UF-018](#uf-018) | The default DoH providers are Google, Cloudflare, Quad9 in dnsdata-js but Cloudflare, Google, Quad9 in Go (since `3a8b8a4`), so a client without providers asks a different one first | `resolver/doh/client.ts` (`default_providers`) | drift | fixed in dnsdata-js; dnsdata-rs affected, same order (Cloudflare, Google; no Quad9) | — | main | same order |
| [UF-019](#uf-019) | The reason code `no-ds` covered three kinds of insecure delegation: a DS proven absent, an Opt-Out NSEC3 covering the child (which proves no signed delegation, not an absent DS), and a DS RRset with no usable DS (UF-017). Fixed: the new codes `opt-out` and `ds-unsupported`, with the same sentinel, which changes JSON values | `verifier/negative.ts`, `verifier/chain.ts`, `verifier/reason.ts` | api-shape | fixed in Go, dnsdata-js and dnsdata-rs | main | main | main |
| [UF-020](#uf-020) | The low-level RRSIG checks accept an RRSIG whose rebuilt wildcard owner is not within its signer, so with the DNSKEYs of several zones in one zone object a child zone's key signs data at a name in the parent | `dnssec/dnssec_zone.ts` | security | fixed in Go, dnsdata-js and dnsdata-rs | v0.21.0 | v0.21.0 | v0.21.0 |
| [UF-021](#uf-021) | The keys the verifier uses are not always the keys it verified: a DNSKEY under another spelling of the zone's name, an unverified DS in the parent, a second DNSKEY answer | `zone/dns_zone.ts`, `verifier/chain.ts` | security | fixed in Go, dnsdata-js and dnsdata-rs | v0.21.0 | v0.21.0 | v0.21.0 |
| [UF-022](#uf-022) | NSEC, NSEC3 and RRSIG records are accepted in denial and wildcard proofs where they prove nothing | `verifier/negative.ts`, `verifier/leaf_negative.ts`, `verifier/wildcard.ts` | security | fixed in Go, dnsdata-js and dnsdata-rs | v0.21.0 | v0.21.0 | v0.21.0 |
| [UF-023](#uf-023) | For a record given as text, the verifier uses or returns more than the octets its signature covers: RRSIG dates (in dnsdata-js every number) wider than their field, extra text after an alias target or a value, the TTL received | `dnssec/rrsig.ts`, `verifier/alias.ts`, `verifier/answer.ts` | security | fixed in Go, dnsdata-js and dnsdata-rs | v0.21.0 | v0.21.0 | v0.21.0 |
| [UF-024](#uf-024) | A response with the TC flag set, which may lack records, is used as if it were complete by every path but UDP: an answer cut short is Bogus or Indeterminate, and stays in the cache. Fixed: it is an error, and the next server is tried | `resolver/message.ts`, `resolver/{doh,dot,auth}/client.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.22.0 | v0.22.0 | v0.22.0 |
| [UF-025](#uf-025) | A DNSKEY without the Zone Key flag, or with a protocol other than 3, verifies signatures | `dnssec/dnssec_zone.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.22.0 | v0.22.0 | v0.22.0 |
| [UF-026](#uf-026) | NSEC3 hashing is not limited, so one response can cost seconds or more. Fixed: an NSEC3 with more than 50 iterations is not used in a proof, and one validation computes at most 3,000 hashes | `verifier/negative.ts`, `verifier/nsec3_hashes.ts` | security | fixed in Go, dnsdata-js and dnsdata-rs | v0.22.0 | v0.22.0 | v0.22.0 |
| [UF-027](#uf-027) | Signature checks are not limited: each RRSIG is checked under every DNSKEY with its key tag, again at each step. Fixed: one validation makes at most 3,000 checks, and past that is Bogus (`sig-check-limit`); an RSA key above 4096 bits is not used | `verifier/sig_checks.ts`, `dnssec/dnskey.ts` | security | fixed in Go, dnsdata-js and dnsdata-rs | v0.22.0 | v0.22.0 | v0.22.0 |
| [UF-028](#uf-028) | With NSEC, the root is never found to be the closest encloser, so the denial of a top-level domain is Indeterminate | `verifier/leaf_negative.ts::closest_encloser_nsec` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.22.0 | v0.22.0 | v0.22.0 |
| [UF-029](#uf-029) | A query of type DS at a signed delegation is Bogus with the label walk, which has gone on into the child. Fixed: Secure | `verifier/chain.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.22.0 | v0.22.0 | v0.22.0 |
| [UF-030](#uf-030) | A query of type RRSIG answered with RRSIGs is Bogus, though they are never signed. Fixed: Indeterminate | `verifier/chain.ts::resolve_leaf` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.22.0 | v0.22.0 | v0.22.0 |
| [UF-031](#uf-031) | A DS with a SHA-1 digest is used next to one with a SHA-256 digest (RFC 4509 §3) | `verifier/chain.ts::match_ksk_with_ds` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.22.0 | v0.22.0 | v0.22.0 |
| [UF-032](#uf-032) | The label walk joins the answers of one zone, so an RRset that differs between two answers does not verify, and the work grows with every answer. Fixed: each answer is judged by itself | `verifier/chain.ts`, `verifier/sig_checks.ts` | security | fixed in Go, dnsdata-js and dnsdata-rs | v0.22.0 | v0.22.0 | v0.22.0 |
| [UF-033](#uf-033) | dnsdata-js reads malformed base64 and hexadecimal in RRSIG, DNSKEY, DS, NSEC3 and trust anchors, and does not find an RRSIG over `TYPE1`. Fixed: read as in Go | `dnssec/{rrsig,dnskey,ds,nsec3}.ts`, `verifier/chain.ts` | bug | fixed in dnsdata-js; Go and dnsdata-rs not affected | — | v0.22.0 | — |
| [UF-034](#uf-034) | White space within the digest of a trust anchor, and line ends within a digest, key or signature given as text, are not read, against RFC 4034. Fixed: read, and an anchor that is not read is named | `dnssec/presentation.ts`, `dnssec/rrsig.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.22.0 | v0.22.0 | v0.22.0 |
| [UF-035](#uf-035) | Letters outside ASCII whose other case is an ASCII letter are read as that letter in NSEC3 hashes and the names of SvcParamKeys. Fixed: malformed | `dnssec/nsec3.ts`, `zone/rr/svcb_rr.ts`, `types/dns_type_table.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.22.0 | v0.22.0 | v0.22.0 |
| [UF-036](#uf-036) | The names in RDATA that is held as octets (RP, NAPTR, AFSDB, … without a handler, and any type in generic form) are not lowercased for a signature, against RFC 4034 §6.2, so an answer with an uppercase letter in such a name is Bogus. Fixed: the signed form is made of the octets by type | `dnssec/dnssec_zone.ts`, `verifier/signed.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.24.0 | v0.24.0 | v0.24.0 |
| [UF-037](#uf-037) | Go presents an AAAA of an IPv4-mapped address as an IPv4 address, and does not read either form back, so such an answer is an error; dnsdata-js reads no IPv6 address that ends in an IPv4 one, and reads one with two `::` | `zone/dns_zone.ts::parse_ipv6` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.24.0 | v0.24.0 | v0.24.0 |
| [UF-038](#uf-038) | The algorithm of a DNSKEY, RRSIG or DS given as text is read as a number only, though RFC 4034 also allows its mnemonic | `dnssec/{dnskey,rrsig,ds}.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.24.0 | v0.24.0 | v0.24.0 |
| [UF-039](#uf-039) | `txt_strings` drops a BOM at the start of a character-string when the value is in generic form | `zone/generic.ts::split_character_strings` | bug | fixed in dnsdata-js; Go not affected | — | v0.24.0 | — |
| [UF-040](#uf-040) | In the JSON of a Result, Go and dnsdata-rs leave out a member of `evidence` without records, where dnsdata-js writes `{}`. Fixed: all write `{}` | `verifier/result.ts` | drift | fixed in Go and dnsdata-rs; dnsdata-js not affected | v0.24.0 | — | v0.24.0 |
| [UF-041](#uf-041) | A DNSKEY with the REVOKE flag is used like any other key, against RFC 5011 §2.1. Fixed: it verifies no signature | `dnssec/sigcheck.ts` | bug (security) | fixed in Go, dnsdata-js and dnsdata-rs | v0.24.0 | v0.24.0 | v0.24.0 |
| [UF-042](#uf-042) | Without a usable time the validity of signatures is not checked: `WithClock(nil)` in Go, a `now` that returns an invalid `Date` in dnsdata-js. Fixed: the system clock, and a `TypeError` | `dnssec/dnssec_zone.ts` | bug (security) | fixed in Go and dnsdata-js; dnsdata-rs not affected | v0.24.0 | v0.24.0 | — |
| [UF-043](#uf-043) | A DS RRset expanded from a wildcard is used without the proof that RFC 4035 §5.3.4 asks for. Fixed: Bogus without it, as other answers | `verifier/chain.ts::descend_into` | bug (security) | fixed in Go, dnsdata-js and dnsdata-rs | v0.24.0 | v0.24.0 | v0.24.0 |
| [UF-044](#uf-044) | The time to read a large zone text grows faster than its length. Fixed: it grows with the length | `zone/dns_zone.ts::read_string` | bug (performance) | fixed in Go and dnsdata-js; dnsdata-rs not affected | v0.24.0 | v0.24.0 | — |
| [UF-045](#uf-045) | The deadline and the abort signal of a DoH query end with the header of the response, so a body that does not arrive is waited for without limit. Fixed: they hold until the body is read | `resolver/doh/client.ts` | bug | fixed in dnsdata-js; Go and dnsdata-rs not affected | — | v0.25.0 | — |
| [UF-046](#uf-046) | The Content-Type of a DoH response is compared as a prefix and with regard to case. Fixed: as a media type | `resolver/doh/client.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-047](#uf-047) | The lenient reader of zone text does not take CR LF for a line end: dnsdata-js reads no record, Go and dnsdata-rs keep the CR in the value | `zone/dns_zone.ts::read_string` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-048](#uf-048) | The lenient reader of dnsdata-js throws at a line that is no record, where Go and dnsdata-rs skip it | `zone/dns_zone.ts::read_string` | drift | fixed in dnsdata-js; Go and dnsdata-rs not affected | — | v0.25.0 | — |
| [UF-049](#uf-049) | A number out of range in MX, SOA, SRV, CAA or a TTL is taken for the largest the field holds, and `NewResourceRecord` in Go cuts a type or class to 16 bits. Fixed: an error | `zone/dns_zone.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-050](#uf-050) | The numbers of a LOC record are read in more forms than RFC 1876 has, and one out of range has a result that depends on the architecture (Go) or on the implementation. Fixed: decimal numbers, checked against their range | `zone/rr/loc_rr.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-051](#uf-051) | An empty label is dropped from a name, and a character outside ASCII in a name or a CAA tag is written in different ways. Fixed: both are refused; octets are written as `\DDD` | `wire/dns_wire.ts`, `wire/canonical_name.ts`, `wire/rdata_decoder.ts` | drift | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-052](#uf-052) | The forms of an address that A, `ipv4hint` and `ipv6hint` take differ. Fixed: the same in all three, and no IPv4-mapped address | `wire/ip_parse.ts` | drift | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-053](#uf-053) | Under `$ORIGIN .` the lenient reader makes `www..` of a relative name | `zone/dns_zone.ts::read_string` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-054](#uf-054) | dnsdata-js reads the hexadecimal and base64 of TLSA, SMIMEA, SSHFP, CERT, OPENPGPKEY and SVCB up to the first character that is neither. Fixed: an error (as UF-033) | `zone/octets.ts`, `zone/rr/*.ts` | bug | fixed in dnsdata-js; Go and dnsdata-rs not affected | — | v0.25.0 | — |
| [UF-055](#uf-055) | The auth and DoT clients make `[[::1]]:53` of `[::1]` without a port | — (dnsdata-js not affected) | bug | fixed in Go and dnsdata-rs; dnsdata-js not affected | v0.25.0 | — | v0.25.0 |
| [UF-056](#uf-056) | The native DoH client of dnsdata-rs writes a URL with characters outside ASCII into the request as it is. Fixed: refused | — (dnsdata-net) | bug | fixed in dnsdata-rs; Go and dnsdata-js not affected | — | — | v0.25.0 |
| [UF-057](#uf-057) | In the browser bindings of dnsdata-rs a validation whose signal is aborted returns a Result when the resolver does not look at the signal | — (dnsdata-wasm) | bug | fixed in dnsdata-rs; Go and dnsdata-js not affected | — | — | v0.25.0 |
| [UF-058](#uf-058) | The value of an SvcParamKey written as a number is read and written as hexadecimal, and `\,` in an `alpn` value is not read. Fixed: values are character-strings (RFC 9460 §2.1, Appendix A). **`key667=ab` now is two octets, not one** | `zone/rr/svcb_rr.ts`, `wire/rdata_svcb.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-059](#uf-059) | The canonical output of a zone takes two records without an encoder for one. Fixed: an error | `zone/dns_zone.ts::records_canonical` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-060](#uf-060) | The zero value of `dnssec.SigStatus` is `SigVerified`. Fixed: `SigInvalid`, which changes the numbers | — (dnsdata-js not affected) | api-shape | fixed in Go; dnsdata-js and dnsdata-rs not affected | v0.25.0 | — | — |
| [UF-061](#uf-061) | The strict reader leaves a type it does not know out of the type list of an NSEC, NSEC3 or CSYNC record. Fixed: refused | `zone/strict.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-062](#uf-062) | A directive of the strict reader and the type given to a command take a letter outside ASCII for the ASCII letter of its other case (as UF-035) | `zone/strict.ts`, `cli/{dnsview,main}.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-063](#uf-063) | A value that cannot be encoded is an error of the presentation format in dnsdata-js, and of the RDATA in Go and dnsdata-rs. Fixed: the class of the error changes | `zone/dns_zone.ts::get_wire_body` | drift | fixed in dnsdata-js; Go and dnsdata-rs not affected | — | v0.25.0 | — |
| [UF-064](#uf-064) | The members of a Result of dnsdata-js are in another order, and five texts of `bogusReason` differ. Fixed: byte for byte that of Go | `verifier/result.ts`, `verifier/chain.ts` | drift | fixed in dnsdata-js; Go and dnsdata-rs not affected | — | v0.25.0 | — |
| [UF-065](#uf-065) | A change to the built-in trust anchors object of dnsdata-js reaches every verifier made later. Fixed: each gets a copy (`builtinRootAnchors()`) | `dnssec/root_anchors.ts` | robustness | fixed in dnsdata-js; Go and dnsdata-rs not affected | — | v0.25.0 | — |
| [UF-066](#uf-066) | `parseRootAnchors` of dnsdata-js takes members the format does not have and values of another type | `dnssec/root_anchors.ts` | robustness | fixed in dnsdata-js; Go and dnsdata-rs not affected | — | v0.25.0 | — |
| [UF-067](#uf-067) | The `dnsview` of dnsdata-js refuses `-cd=1` and `-timeout .5s`, which that of Go takes | `cli/dnsview.ts` | drift | fixed in dnsdata-js; Go and dnsdata-rs not affected | — | v0.25.0 | — |
| [UF-068](#uf-068) | `Zone.print(0)` of dnsdata-js prints nothing, where Go and dnsdata-rs print every type | `zone/dns_zone.ts::print` | drift | fixed in dnsdata-js; Go and dnsdata-rs not affected | — | v0.25.0 | — |
| [UF-069](#uf-069) | The class of a record is not looked at by the verifier, and an RRSIG of one class is tried on an RRset of another. Fixed: records of class IN only | `verifier/chain.ts`, `dnssec/dnssec_zone.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-070](#uf-070) | The times of an RRSIG are compared as plain numbers, though they start again at 0 in 2106 (RFC 4034 §3.1.5). Fixed: as serial numbers; a signature that expires more than 2^31 seconds from now is `sig-expired` | `dnssec/clock.ts`, `verifier/signed.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-071](#uf-071) | The TTL of an answer is not limited by that of the RRSIG (RFC 4035 §5.3.3). Fixed, so `ttl` and `negativeTtl` can be smaller | `verifier/signed.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-072](#uf-072) | An NSEC3 whose owner or next hash is not a whole hash, or whose owner is not right below the apex, takes part in proofs; a delegation with a CNAME is proven to have no DS | `verifier/negative.ts`, `dnssec/{nsec,nsec3}.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-073](#uf-073) | When a zone has signed NSEC or NSEC3 records that contradict each other, the outcome depends on their order, which in Go is not fixed. Fixed: they are tried in one order | `verifier/{negative,leaf_negative}.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-074](#uf-074) | An NSEC without the bits of NSEC and RRSIG is a proof that the name has none, though the two bits are to be ignored (RFC 4035 §5.4) | `dnssec/nsec.ts` | bug | fixed in Go, dnsdata-js and dnsdata-rs | v0.25.0 | v0.25.0 | v0.25.0 |
| [UF-075](#uf-075) | dnsdata-js reads and writes some values otherwise than Go: strings of more than 255 octets in HINFO and NAPTR, the digits of an EUI, white space and missing data in SSHFP, TLSA and SMIMEA, a line end in NAPTR, empty names | `zone/character_string.ts`, `zone/dns_zone.ts`, `zone/rr/{dane,eui,hinfo,naptr,sshfp}_rr.ts` | bug | fixed in dnsdata-js; Go and dnsdata-rs not affected | — | v0.25.1 | — |
| [UF-076](#uf-076) | The lenient reader and the CSYNC handler leave a type they do not know out of the record (UF-061 was the strict reader). Fixed: an error | — (dnsdata-js not affected) | bug | fixed in Go and dnsdata-rs; dnsdata-js not affected | v0.25.1 | — | v0.25.1 |
| [UF-077](#uf-077) | The strict reader refuses a NAPTR record in parentheses over several lines in a file with CR LF | — (dnsdata-js not affected) | bug | fixed in Go and dnsdata-rs; dnsdata-js not affected | v0.25.1 | — | v0.25.1 |

UF status legend:

- `pending` — handled on the Go side; not yet addressed upstream
- `filed` — issue / PR opened against dnsdata-js
- `fixed-upstream` — landed in dnsdata-js; Go-side deviation note can be removed
- `undecided` — recorded; whether to change anything is still open

## Summary — UP (proposals / port-back)

| ID | Description | dnsdata-go source | Status | go | js | rs |
|---|---|---|---|---|---|---|
| [UP-001](#up-001) | DNSSEC chain validator with pluggable Resolver, four-state Verdict, and JSON-friendly Result | `verifier/` | [landed-upstream (#17)](https://github.com/shigeya/dnsdata-js/pull/17) | v0.1.0 | v0.4.0 | main |
| [UP-002](#up-002) | DNS message wire-format parser + RDATA-to-presentation decoders, kept in `wire/` so packages stay acyclic | `wire/message.go`, `wire/rdata.go`, `wire/name_decompress.go` | [landed-upstream (#19)](https://github.com/shigeya/dnsdata-js/pull/19) | v0.1.0 | v0.4.0 | main |
| [UP-003](#up-003) | UDP+TCP authoritative-DNS client with TC-flag fallback and multi-server failover, sharing the EDNS / DO query builder with the DoH client | `resolver/auth/` | [landed-upstream (#21)](https://github.com/shigeya/dnsdata-js/pull/21) | v0.1.0 | v0.4.0 | main (`5213740`) |
| [UP-004](#up-004) | NSEC / NSEC3 negative-proof primitives + Insecure-delegation + leaf NODATA / NXDOMAIN classification, six-state Verdict | `dnssec/canon.go`, `dnssec/nsec.go`, `dnssec/nsec3.go`, `verifier/negative.go`, `verifier/leaf_negative.go`, `verifier/verdict.go` | [landed-upstream (#22)](https://github.com/shigeya/dnsdata-js/pull/22) | v0.2.0 | v0.4.0 | main |
| [UP-005](#up-005) | CNAME / DNAME chasing with worst-of verdict combination, alias-loop detection, MaxAliasHops cap, AliasStep records | `verifier/alias.go`, `verifier/chain.go::Validate`, `verifier/result.go::AliasStep` | [landed-upstream (#23)](https://github.com/shigeya/dnsdata-js/pull/23) | v0.2.0 | v0.4.0 | main |
| [UP-006](#up-006) | Wildcard-synthesised positive answer support: digest target reconstruction (RFC 4035 §5.3.2) + next-closer non-existence proof (§5.3.4), `Result.Wildcard` evidence field | `dnssec/canon.go`, `dnssec/zone.go::CreateDigestTarget`, `verifier/wildcard.go`, `verifier/result.go::WildcardInfo` | [landed-upstream (#24)](https://github.com/shigeya/dnsdata-js/pull/24) | v0.2.0 | v0.4.0 | main |
| [UP-007](#up-007) | DoH (RFC 8484) client with provider failover, EDNS(0)/DO query builder shared with `resolver/auth`, raw-bytes Query plus parsing Resolve; replaces TS's legacy Google JSON-API client | `resolver/doh/` | landed-upstream (dnsdata-js `23297ad`) | v0.1.0 | v0.4.0 | main (`2a5c56c`) |
| [UP-008](#up-008) | Pluggable `Cache` interface + built-in `MemoryCache` consulted before every `Resolver.Query`; lets a batch run reuse root/TLD DNSKEY/DS rrsets (DESIGN.md §4 SHOULD #13) | `verifier/cache.go`, `verifier/verifier.go::WithCache`, `verifier/chain.go::loadRecords` | [landed-upstream (#25)](https://github.com/shigeya/dnsdata-js/pull/25) | v0.4.0 | v0.4.0 | main |
| [UP-009](#up-009) | Resolver response shape: `Resolve()` now returns `(resolver.Response, error)` where `Response = {Records, AD, RCode}`; non-zero RCODE surfaces as data rather than error so callers can distinguish NXDOMAIN/NODATA/SERVFAIL and consumers (mailsec-probe) can observe AD without re-parsing | `resolver/resolver.go`, `resolver/{doh,auth}/resolve.go`, `verifier/resolver.go`, `verifier/chain.go::loadRecords` | [landed-upstream (#28)](https://github.com/shigeya/dnsdata-js/pull/28) | v0.6.0 (v0.5.0-rc.1) | v0.6.0 | main |
| [UP-010](#up-010) | RFC 3597 unknown types as first class: `TYPE<n>` / `CLASS<n>` mnemonics everywhere a name is parsed or printed, and `\# <len> <hex>` generic RDATA accepted for any type and written back verbatim; shared round-trip vectors in `testdata/rdata_roundtrip.json` | `types/rfc3597.go`, `zone/generic.go`, `zone/rr.go::{Handler,WireBody}`, `dnssec/zone.go::SignRR` | landed-upstream (dnsdata-js `a5ea02d`) | v0.7.0 | v0.7.0 | main |
| [UP-011](#up-011) | Strict master-file reader: `Zone.ReadStringStrict` rejects what `ReadString` silently skips, with a line-numbered `*ParseError`, and leaves the zone untouched on error | `zone/strict.go` | landed-upstream (dnsdata-js `5bcfd8c`) | v0.7.0 | v0.7.0 | main (`f2df134`) |
| [UP-012](#up-012) | Deterministic output: `Zone.RecordsCanonical` / `PrintCanonical` in RFC 4034 §6 canonical order with duplicates removed; `zone.CompareCanonicalNames` (dnssec's now delegates to it) | `zone/canonical.go`, `dnssec/canon.go` | landed-upstream (dnsdata-js `5bcfd8c`) | v0.7.0 | v0.7.0 | main |
| [UP-013](#up-013) | Zone signer: key generation and loading (PKCS#8 PEM, BIND `.private`), DS / trust-anchor derivation, NSEC chain, `SignZone` with KSK/ZSK split or CSK and caller-supplied validity window | `dnssec/signer/` | landed-upstream (dnsdata-js `4faff87`) | v0.7.0 | v0.7.0 | main (`ccefeb2`, merged in `1725e38`) |
| [UP-014](#up-014) | In-memory authority (`verifier.Resolver`) for signed zones with DS from the parent side, referrals, NSEC proofs, CNAME / DNAME / wildcard, fault injection; private-root validation fixed by tests, an example and shared vectors in `testdata/signed/` | `resolver/memory/` | landed-upstream (dnsdata-js `14638e0`) | v0.7.0 | v0.7.0 | main |
| [UP-015](#up-015) | `Result.Answer`: the validated terminal RRset (presentation value, RDATA octets, TTL) and the RRSIGs that verified it with their validity windows; set only for Secure | `verifier/result.go`, `verifier/answer.go`, `verifier/chain.go::resolveLeaf` | landed-upstream (dnsdata-js `aba7822`) | v0.7.0 | v0.7.0 | main |
| [UP-016](#up-016) | Optional CD (checking disabled) bit on queries: `wire.BuildQueryWithOptions`, `WithCheckingDisabled` on the DoH and auth clients | `wire/query.go`, `resolver/{doh,auth}/client.go` | landed-upstream (dnsdata-js `2a8e6f7`) | v0.8.0 | v0.8.0 | main (query builder; `checking_disabled` on the auth, DoT and DoH clients) |
| [UP-017](#up-017) | Type-specific presentation of TLSA / SMIMEA and SVCB / HTTPS in `RDataToString`, generic only where the zone parser could not read the result back | `wire/rdata_svcb.go` | landed-upstream (dnsdata-js `4a08085`) | v0.8.0 | v0.8.0 | main |
| [UP-018](#up-018) | NSEC3 signing (RFC 5155 §7.1; RFC 9276 profile by default, salt / iterations / opt-out as options) and NSEC3 proofs from the in-memory authority (§7.2) | `dnssec/signer/nsec3.go`, `resolver/memory/nsec3.go` | landed-upstream (dnsdata-js `0e76011`) | v0.8.0 | v0.8.0 | main (signer `dnssec/signer/nsec3.rs` and memory proofs) |
| [UP-019](#up-019) | DNS-over-TLS client (RFC 7858, RFC 8310 strict authentication) sharing the stream framing with the auth client | `resolver/dot/`, `resolver/internal/{stream,message}` | landed-upstream (dnsdata-js `b338bc2`) | v0.8.0 | v0.8.0 | main (`4b52431`) |
| [UP-020](#up-020) | `dnsview` diagnostic command: validate queries against one server and print each `Result` as a JSON line | `cmd/dnsview/` | landed-upstream (dnsdata-js `c0f3622`) | v0.9.0 | v0.9.0 | main (`e81f631`) |
| [UP-021](#up-021) | OPKEY RDATA (`draft-shigeya-dns-opkey`) on the TLSA codec. (A) the OPKEY RR type (`types.OPKEYType` and the mnemonic): withdrawn, since draft -01 dropped the OPKEY RR; removed from Go in v0.14.0. (B) usable-record predicate, strict constructor, TLSA RRset as OPKEY, SPKI matching: kept | `zone/opkey.go` (B); `types/opkey.go` (A, removed) | (A) withdrawn; (B) Go, js in part | v0.12.0 ((A) removed in v0.14.0) | main ((B) in part: `new_opkey`, `new_opkey_for_spki`, `opkey_check` / `opkey_usable`, `match_opkey_spki`; (A) out of scope) | main ((B) only; (A) removed) |
| [UP-022](#up-022) | UDP retransmission in the auth client: N attempts per server on one socket with the same ID, per-attempt timeout, stray datagrams skipped, context bounds the whole query | `resolver/auth/udp.go`, `resolver/auth/client.go` | landed-upstream (dnsdata-js `1b388be`) | v0.13.0 | v0.14.0 | main (`5213740`: the auth client was written with retransmission) |
| [UP-023](#up-023) | `dnsview -transport udp\|dot\|doh`: validate against one DoT or DoH server as well as plain DNS | dnsdata-rs `crates/dnsview/` (Go: `cmd/dnsview/run.go`) | landed in all three (originated in dnsdata-rs) | main | main | main (`65eafd1`) |
| [UP-024](#up-024) | `AliasStep.Wildcard`: a CNAME / DNAME hop synthesised from a wildcard carries the same `WildcardInfo` as `Result.Wildcard`, and without the next-closer proof the hop is Bogus (`wildcard-proof-missing`); shared vectors `x.wc` / `x.wcw` in `testdata/signed/` | `verifier/wildcard.go::provenWildcard`, `verifier/alias.go`, `verifier/result.go::AliasStep` | landed in all three | main | main | main |
| [UP-025](#up-025) | `Result.NegativeSOA` (the signature-verified SOA of a secure negative answer and its RFC 2308 negative-caching TTL) and `AliasStep.TTL`; `resolver/memory` puts the apex SOA in negative answers; shared vectors `negativeSoa` / `aliasTtls` | `verifier/negative_soa.go`, `verifier/alias.go`, `verifier/result.go`, `resolver/memory/answer.go` | landed in all three | main | main | main |
| [UP-026](#up-026) | Opt-in zone-cut discovery from RRSIG signer names (`WithCutDiscovery(CutBySigner)`; default `CutByLabel`, unchanged): DS asked for at the zone cuts only, not at every label; falls back to the label walk with a `cut-fallback` event; `dnsview -cut-discovery label\|signer` | `verifier/cut.go`, `verifier/chain.go`, `cmd/dnsview/run.go` | landed in all three | main | main | main |
| [UP-027](#up-027) | Signatures that verified, remembered across `Validate` calls in a `dnssec.VerifiedSignatures` the caller creates (`WithVerifiedSignatures`; off by default): the public-key computation is skipped for those it holds, and every `Result` is the same (DESIGN.md §4 SHOULD #13a) | `dnssec/verified_signatures.go`, `dnssec/sigcheck.go`, `verifier/verifier.go` | landed in all three | v0.23.0 | v0.23.0 | v0.23.0 |
| [UP-028](#up-028) | The `p256-ring` feature of dnsdata-rs: P-256 signatures checked by `ring`, which has assembly, instead of the `p256` crate. Off by default, no effect on `wasm32`, the same results | dnsdata-rs `dnssec/p256_verify.rs` | landed in dnsdata-rs; Go and dnsdata-js have assembly already | — | — | v0.25.0 |

UP status legend:

- `proposed` — Go ships the functionality; TS port-back not started
- `filed` — issue opened against dnsdata-js to track the TS port
- `in-progress` — TS port underway (link the PR in the entry body)
- `landed-upstream` — equivalent functionality merged in dnsdata-js

---

## UF-001

### `domain_name2wire`'s `| 0x20` corrupts underscore

**TS source:** `packages/core/src/lib/dns_wire.ts:16`

```ts
bytes.push(d.charCodeAt(k) | 0x20); // lowercase
```

**Problem.** `b | 0x20` lowercases ASCII letters correctly but maps `'_'`
(0x5F = `0101 1111`) to 0x7F (DEL).

DKIM (`selector._domainkey.example.com`), DMARC (`_dmarc.example.com`), TLSA
(`_443._tcp.example.com`), MTA-STS (`_mta-sts.example.com`) and other
mail-security records rely heavily on underscore-prefixed labels. The
corruption is therefore **practically fatal** for this library's primary use
case. The spec tests don't exercise underscore, so the bug is silent.

**Go-side handling.** `wire/name.go:asciiToLower` implements proper ASCII
tolower (apply `+ 0x20` only when `'A' <= b <= 'Z'`, pass through otherwise),
matching RFC 4034 §6.2 canonical-form rules.

**Recommended TS fix:**

```ts
function ascii_to_lower(c: number): number {
    return (c >= 0x41 && c <= 0x5A) ? c + 0x20 : c;
}
// ...
bytes.push(ascii_to_lower(d.charCodeAt(k)));
```

Add a `_dmarc.example.com.` round-trip case to `tests/lib/dns_wire.spec.ts`.

**See also:** `wire/name.go`, `wire/doc.go`, `TestDomainNameToWire_Underscore`.

**Tracking:** fixed in [shigeya/dnsdata-js#11](https://github.com/shigeya/dnsdata-js/pull/11) (closes [#1](https://github.com/shigeya/dnsdata-js/issues/1)).

---

## UF-002

### Missing label / name length validation

**TS source:** `packages/core/src/lib/dns_wire.ts:1-32`

**Problem.** RFC 1035 §2.3.4 caps DNS labels at 63 octets and total name length
(including length octets) at 255 octets. `domain_name2wire` enforces neither.

- A label longer than 63 octets has only its low 8 bits written into the length
  octet, causing silent corruption. The high two bits may collide with the
  compression-pointer prefix (`0b11`), so decoders are likely to misinterpret
  the byte as a pointer.
- A name longer than 255 octets is broken once assembled into a DNS packet.

**Go-side handling.** `wire/name.go` returns `ErrLabelTooLong` for labels > 63
octets and `ErrNameTooLong` when the encoded form exceeds 255 octets.

**Recommended TS fix.** `domain_name2wire` should reject (throw) on label /
name overflow. A dedicated `class DNSWireError extends Error` is preferable to
a bare `RangeError` (and fits naturally with UF-003).

`wire2domain_name` should be symmetrically defensive: (a) reject a length
byte ≥ 64 as either a compression pointer or invalid, (b) reject input shorter
than the declared label length (truncation).

**See also:** `wire/name.go`, `TestDomainNameToWire_LabelTooLong`,
`TestDomainNameToWire_NameTooLong`, `TestWireToDomainName_Compressed`,
`TestWireToDomainName_Truncated`.

**Tracking:** fixed in [shigeya/dnsdata-js#14](https://github.com/shigeya/dnsdata-js/pull/14) (closes [#2](https://github.com/shigeya/dnsdata-js/issues/2)).

---

## UF-003

### Unknown enum inputs throw bare `RangeError`; no typed classification

**TS source:** `dns_type_table.ts:18, 31, 59, 86, 122, 135, 158, 170, 181, 275, 292, 308`

**Problem.** `OpCodeToString` / `RCodeToString` / `RRTypeToString` /
`RRClassToString` each throw a bare `RangeError` on unknown input. Callers
have to:

- distinguish "unknown opcode" from "unknown rrtype" by matching on the
  message string, and
- depend on human-readable strings such as
  `"RRTypeToString: unknown ns_type: <999>"`.

**Go-side handling.** `types/errors.go` declares sentinel errors; callers
identify them with `errors.Is(err, types.ErrUnknownRRType)`.

```go
var (
    ErrUnknownOpCode  = errors.New("unknown opcode")
    ErrUnknownRCode   = errors.New("unknown rcode")
    ErrUnknownRRType  = errors.New("unknown rr type")
    ErrUnknownRRClass = errors.New("unknown rr class")
    ErrUnknownAlgo    = errors.New("unknown dnssec algorithm")
)
```

**Recommended TS fix.** Use TypeScript `Error` subclasses so callers can
discriminate via `instanceof`:

```ts
export class UnknownOpCodeError extends RangeError {
    constructor(public readonly opcode: number) {
        super(`unknown ns_opcode: ${opcode}`);
    }
}
// ... same shape for UnknownRCodeError / UnknownRRTypeError / UnknownRRClassError
```

**See also:** `types/errors.go`, the `_Unknown` cases in `types/*_test.go`.

**Tracking:** fixed in [shigeya/dnsdata-js#16](https://github.com/shigeya/dnsdata-js/pull/16) (closes [#3](https://github.com/shigeya/dnsdata-js/issues/3)).

---

## UF-004

### `ResourceRecord.get_wire_body` silently emits nothing on malformed RDATA

**TS source:** `packages/core/src/lib/dns_zone.ts:175-295`

**Problem.** Every per-type encoder (`_wire_body_a`, `_wire_body_mx`,
`_wire_body_srv`, `_wire_body_caa`, ...) returns early via `if (!m) return`
when the presentation value fails to parse, leaving the builder unchanged.
The caller cannot tell the difference between (a) "type has no encoder",
(b) "encoder ran successfully and produced an empty RDATA", and (c)
"value was malformed and the entire record was silently dropped".

Result: a typo in zone-file presentation form (e.g. `MX foo bar` instead
of `MX 10 bar.example.`) produces a packet with a missing RR rather than
a clear error.

**Go-side handling.** `zone/rr.go` returns `ErrRDataFormat` from
`WireBody` when a built-in encoder sees a malformed value. Callers can
detect this with `errors.Is(err, zone.ErrRDataFormat)`.

**Recommended TS fix.** Have each `_wire_body_*` throw
`DNSZoneRDataFormatError` (already defined in `dns_exception.ts`!) when
its regex fails or when `parse_ipv4` / `parse_ipv6` return null. The
public `get_wire_body` should propagate the throw; alternatively change
its return type to `boolean` (success) for back-compat.

`get_wire_body` should also disambiguate "no encoder for this type" from
"encoder failed to parse". A separate `has_encoder(type)` predicate is
the easiest path.

**See also:** `zone/rr.go`, `zone/handler_test.go`
(`TestWireBody_MalformedAReturnsError`, `TestWireBody_MalformedMXReturnsError`,
`TestWireBody_UnsupportedTypeIsNoOp`).

**Tracking:** fixed in [shigeya/dnsdata-js#15](https://github.com/shigeya/dnsdata-js/pull/15) (closes [#4](https://github.com/shigeya/dnsdata-js/issues/4)).

---

## UF-005

### RRSIG digest target: RRset order and duplicates

**TS source:** `packages/core/src/dnssec/dnssec_zone.ts:98-105` (`create_digest_target`). Go had the same code until this fix.

**Problem.** Each RR body is built as `RDLENGTH || RDATA` and the bodies are sorted as byte strings, so the length prefix decides the order whenever members differ in length. RFC 4034 §6.3 orders by the RDATA alone ("absence of an octet sorts before a zero octet"). Example: RDATA `b` (1 octet) and `ab` (2 octets) — the RFC order is `ab`, `b`; the prefixed order is `b`, `ab`. Signatures made by other signers over such RRsets (NS sets with names of different lengths, TXT, DNSKEY sets mixing key sizes) fail to verify, and signatures made here fail elsewhere.

The same section requires duplicate RRs to be removed. Without that, an RRset that received the same record twice — which the chain walker does when a DS probe and the leaf query both return the same NSEC — produces a digest over both copies and never verifies.

**Go-side handling.** `dnssec/zone.go::CreateDigestTarget` sorts on `body[2:]` and compacts equal bodies. A body shorter than its RDLENGTH (a type with no encoder) is now an error instead of an empty member. Tests: `dnssec/canonical_digest_test.go` (`TestCreateDigestTarget_OrdersByRDataOnly`, `TestCreateDigestTarget_DropsDuplicates`).

**Recommended TS fix.** Compare `a.subarray(2)` with `b.subarray(2)` and drop adjacent equal bodies after sorting.

**Tracking:** fixed-upstream in dnsdata-js `4dffc7a` (`create_digest_target`; test `tests/dnssec/canonical_digest.spec.ts`).

---

## UF-006

### RRSIG validity window is not enforced

**TS source:** `packages/core/src/dnssec/dnssec_zone.ts` (`verify_rrsig`), `packages/core/src/verifier/`. Go had the same gap until this fix (`WithClock` was accepted and ignored).

**Problem.** RFC 4035 §5.3.1 requires the validator's current time to fall within `[inception, expiration]`. Neither sibling compared them, so an expired or not-yet-valid signature produced a Secure verdict.

**Go-side handling.** `dnssec.Zone.SetClock(now func() time.Time)` makes `VerifyRRSIG` reject a signature outside its window (both ends inclusive). With no clock set, `dnssec.Zone` behaves as before. The verifier sets its clock (`WithClock`, default `time.Now`) on every zone it builds, so expired or future signatures now yield Bogus. Tests: `dnssec/canonical_digest_test.go::TestVerifyRRSet_ValidityWindow`, `verifier/validity_test.go`.

**Recommended TS fix.** Add an optional clock to `DNSSECZone` and pass the verifier's `now` into every zone the chain walker creates.

**Tracking:** fixed-upstream in dnsdata-js `4dffc7a` (`DNSSecZone.set_clock`; the verifier's `now` option now takes effect).

---

## UF-007

### Alias answers and wildcard / empty non-terminal NODATA

**TS source:** `packages/core/src/verifier/chain.ts` (leaf step at :272, record count at :363), `packages/core/src/verifier/leaf_negative.ts`. The code was ported from Go (UP-004 / UP-005), and Go had the same four defects until this fix. They were found by validating against BIND 9.20 (authoritative) and Unbound 1.25 (recursive), with delv as the reference.

**Problem.**

1. *DNAME answers are Bogus.* The leaf step tries CNAME before DNAME. A DNAME answer carries the CNAME the server synthesised from it, which has no RRSIG (RFC 6672 §5.3.1), so the CNAME check fails and the signed DNAME is never reached.
2. *Alias answers through a recursive resolver are Bogus.* The record count compares types only. A recursive resolver puts the alias target's RRset (same type, other owner) into the same answer, so the count is non-zero and the walker verifies a qname RRset that does not exist.
3. *Wildcard NODATA and empty non-terminal NODATA are classified as NXDOMAIN.* The NXDOMAIN proof accepts an NSEC *matching* `*.<ce>` as a denial of the wildcard, although a match proves the wildcard exists; and a covering NSEC whose next name is below qname (qname is an empty non-terminal) passes as an NXDOMAIN cover. The rcode of both answers is NOERROR.
4. *NSEC3 wildcard NODATA is Indeterminate.* There is no RFC 5155 §8.7 proof (closest-encloser proof plus an NSEC3 matching `*.<ce>` without qtype).

**Go-side handling.** `verifier/chain.go::resolveLeaf` tries DNAME first and derives the target from the DNAME; the synthesised CNAME is not used. `applyRecords` counts only records owned by the queried name. `verifier/leaf_negative.go`: `proveNoDataWithNSEC` accepts the empty non-terminal and wildcard NODATA shapes, `proveNoDataWithNSEC3` accepts wildcard NODATA, and the NXDOMAIN proofs reject both (wildcard must be covered, not matched; next name must not be below qname). Tests: `verifier/alias_shapes_test.go`, `verifier/negative_shapes_test.go`, and two rows in `resolver/memory/memory_test.go::TestHierarchy_Verdicts`.

**Recommended TS fix.** Mirror the Go change in `chain.ts` (swap `try_cname` / `try_dname`, compare the owner in the count) and `leaf_negative.ts`, and port the tests.

**Tracking:** fixed-upstream in dnsdata-js `110e51e` (`resolve_leaf`, `apply_records`, `leaf_negative.ts`; tests `tests/verifier/verifier_shapes.spec.ts` and two rows in `tests/resolver/memory/hierarchy.spec.ts`).

---

## UF-008

### Case of names in NSEC and SVCB / HTTPS RDATA

**TS source:** `packages/core/src/dnssec/nsec.ts:169` (`get_wire_body`), `packages/core/src/zone/rr/svcb_rr.ts:220` (`get_wire_body`), `packages/core/src/wire/rdata_svcb.ts:81` (the target check in `rdata_to_string`). Go had the same code until this fix.

**Problem.** Every name written to the wire went through `domain_name2wire`, which lowercases. RFC 4034 §6.2 lowercases the names in RDATA only for the types on its list, and RFC 6840 §5.1 takes NSEC off that list and closes it to later types, so the canonical form of NSEC (next domain name) and of SVCB / HTTPS (target name, RFC 9460) keeps the case. A signer that follows this — BIND 9.20 `dnssec-signzone` does — signs `alias.example. NSEC Alpha.example. …` and `svc.example. SVCB 1 Target.Example.` with the upper-case octets, and both siblings computed the digest over lowercased ones:

- NSEC with a mixed-case next name (a zone with a mixed-case owner name has one) failed through every resolver, since the received NSEC is re-encoded from its presentation form. Denial-of-existence proofs that need it were Bogus.
- SVCB / HTTPS with a mixed-case target failed when read from zone text (`zone`, the in-memory authority). Through the resolvers it verified, because `rdata_to_string` falls back to the generic form for such a target and the received octets are kept.
- Signatures made here were self-consistent but differed from what other validators compute, for the same names.

The types on the list (NS, CNAME, SOA, PTR, MX, RP, NAPTR, SRV, DNAME, RRSIG, …) are lowercased as before; that is correct and does not change.

**Go-side handling.** `wire.DomainNameToWirePreserveCase` copies labels verbatim; `dnssec.NSEC.WireBody` and `zone.SVCB.WireBody` use it, and `svcbTargetIsPlain` compares against it, so `RDataToString` prints a mixed-case SVCB / HTTPS target in presentation form. Tests: `zone/name_case_test.go::TestWireBody_NameCase` (presentation path, list types still lowercased), three new vectors in `testdata/rdata_roundtrip.json` (received path), `wire/name_test.go::TestDomainNameToWirePreserveCase`, the `uppercase target` row of `wire/rdata_svcb_test.go`, and `dnssec/bind_case_test.go::TestVerifyRRSIG_BINDMixedCase` over `testdata/bind/case.example.zone`, a zone signed by BIND with mixed-case names (four of its signatures failed before).

**Recommended TS fix.** Add `domain_name2wire_preserve_case` next to `domain_name2wire`, use it in `NSEC.get_wire_body`, `SVCB.get_wire_body` and the SVCB target check, and port the tests and vectors.

**Tracking:** fixed-upstream in dnsdata-js `ec3bb61` (`domain_name2wire_preserve_case`; tests `tests/zone/name_case.spec.ts`, `tests/dnssec/bind_case.spec.ts`, the shared vectors).

---

## UF-009

### RDATA names past the RDATA, and RDATA outside the message

**TS source:** `packages/core/src/wire/rdata_decoder.ts:117-322` (`decode_single_name`, `decode_mx`, `decode_soa`, `decode_srv`, `decode_rrsig`, `decode_nsec`). Go had the same gaps until this fix.

**Problem.** `RDataToString(msg, type, rdata, rdataStart)` decodes the names in RDATA from the whole message, so that compression pointers can leave the RDATA. Two checks were missing:

- A name that runs past the end of its RDATA was accepted. For NS / CNAME / PTR / DNAME, MX and SRV the decoder read the next record's octets as part of the name and returned it. For NSEC, Go sliced `msg[next : rdataStart+len(rdata)]` with `next` past the end and panicked (`slice bounds out of range [3:1]`); TS's `subarray` returned an empty bitmap, so the NSEC listed no types. Only RRSIG checked its signer.
- RDATA that does not lie within the message (an inconsistent `rdataStart` / `rdata` from a caller) made the RRSIG, SOA and NSEC decoders slice or read past the message: a panic in Go, `RangeError` from `DataView` in TS.

A response is parsed record by record (`resolver/internal/message`), so in Go one malformed NSEC from a server crashed the caller instead of failing the query.

**Go-side handling.** `rdataEnd` checks that the RDATA lies within the message, and `parseRDataName` decodes a name and fails with `ErrRData` (`… extends past rdata`) unless it ends within the RDATA; every decoder that reads a name from the message uses both. A name that leaves the RDATA through a compression pointer to an earlier name is still fine: what is checked is where the name ends as it appears in the RDATA. Trailing octets after a single name are still tolerated, as before. Tests: `wire/rdata_bounds_test.go` over the new shared vectors `testdata/rdata_bounds.json` (13 malformed inputs, 3 valid ones); before the fix ten of them failed, four with a panic.

**Recommended TS fix.** Add the same two checks (`rdata_end`, `parse_rdata_name`) in `rdata_decoder.ts`, throwing `DNSRDataDecodeError`, use them in the six decoders, and read the shared vectors.

**Tracking:** fixed-upstream in dnsdata-js `5b43e83` (`rdata_end`, `parse_rdata_name`; test `tests/wire/rdata_bounds.spec.ts` over the shared vectors; released as dnsdata-js 0.11.1).

---

## UF-010

### An empty CNAME / DNAME target is chased as the root

**TS source:** `packages/core/src/verifier/alias.ts:29-31` (`try_cname`) and `:66-68` (`try_dname`). Here TS is the one that already rejects; Go (`verifier/alias.go:26-30`, `:68-72`) and dnsdata-rs (`verifier/alias.rs`) do not.

**Problem.** `tryCNAME` and `tryDNAME` normalise the target with `normalizeQName` and then return a Bogus hop with `alias-target-invalid` ("CNAME target is empty" / "DNAME target is empty") when it is `""`. `normalizeQName` never returns `""`: it maps an empty or blank string to `"."`. So in Go, a CNAME or DNAME whose value is empty (or only whitespace) is followed to the root, and the walk then classifies the root as the next hop's name instead of reporting the alias as invalid. dnsdata-js compares against both `""` and `"."`, so it reports Bogus with `alias-target-invalid`; the siblings give different verdicts and reason codes for the same records. dnsdata-rs was ported from Go and has Go's behaviour.

Whether a target of exactly `"."` (a CNAME to the root, which is legal on the wire but useless) should also be invalid is part of the fix: TS treats it as invalid today.

**Decision.** A target of `"."` is invalid too, as in dnsdata-js. Once normalised, an empty or blank value and the root are the same string, so one check covers both: `normalizeQName(value) == "."` → Bogus, `alias-target-invalid`, with the reasons and the failure points dnsdata-js already gives ("CNAME target is empty" at the CNAME owner, "DNAME target is empty" at the DNAME owner). The check stays before the signature check, so an unsigned empty alias is still `alias-target-invalid`, not `no-rrsig`.

**Go-side handling.** Fixed in v0.14.0 (a public verdict changes, so a minor release): `verifier/alias.go::isInvalidAliasTarget`, used by `tryCNAME` and `tryDNAME`. Tests: `verifier/reason_test.go` (empty, blank and root CNAME; empty and root DNAME). Shared vectors: `testdata/signed/` gains `toroot.example.test. CNAME .` and `dn.example.test. DNAME .`, and `cases.json` gains two cases (`toroot.example.test./A`, `x.dn.example.test./A`) that expect `bogus` with the new optional `reasonCode` field `alias-target-invalid`. Before the fix Go gave `secure-nodata` and `indeterminate` for them. The zones were regenerated, so every signature in `testdata/signed/` changed: the siblings copy the whole directory again and check `reasonCode` where a case gives it.

**dnsdata-js:** the code already rejected, so no code change: `testdata/signed/` copied again (all nine files identical to Go's) and the vector tests check `reasonCode`; the two new cases are Bogus with `alias-target-invalid` (dnsdata-js `54d4059`, in v0.14.0). **dnsdata-rs:** the same check in `verifier/alias.rs` (an empty or `"."` target is invalid), the vectors copied, and `reasonCode` checked (dnsdata-rs `50553d6`).

**Tracking:** fixed in all three: Go and dnsdata-js in v0.14.0, dnsdata-rs on main.

---

## UF-011

### Evidence lists the same record more than once

**TS source:** `packages/core/src/verifier/chain.ts:458-463` (`apply_records`) and `:501` (`push_evidence`). Go (`verifier/chain.go::applyRecords`) and dnsdata-rs (`verifier/chain.rs::apply_records`) had the same code.

**Problem.** Every answer the walk loads goes through `applyRecords`, which appends the presentation value of each DNSKEY, DS and RRSIG to `Result.Evidence` without checking whether the list already holds it. The walk sees some records more than once:

- Each alias hop walks again from the root (`Validate` calls `validateOneHop` per hop), so after one CNAME or DNAME hop the root, TLD and zone DNSKEY / DS RRsets and their RRSIGs are all listed twice; `Evidence.DNSKEYs["example.test."]` holds four values for a zone with two keys.
- Within one hop, two answers can carry the same record. In an NSEC3 zone, a query for `x.wild.example.test.` denies DS at `wild.example.test.` and at `x.wild.example.test.`; both denials return the same NSEC3, and its RRSIG is listed twice.

Verdicts are not affected (validation reads the zone, not the evidence), but the lists stop being RRsets (RFC 2181 §5: an RRset never holds the same record twice), and their length grows with the number of hops. `Result.Chain` already merges a zone step that an earlier hop added and skips signature checks it already holds; the evidence did not. Over the resolver/memory test hierarchy signed in eleven ways (NSEC, NSEC3, opt-out, Ed25519 / P-384 / RSA leaves, aliases, an expired leaf), 52 of 137 queries showed a repeated value, 532 extra values in all; the Result JSON of Go and dnsdata-rs was byte-for-byte the same, repeats included.

**Fix.** Append a value only when the list under its key does not hold it yet, keeping the order in which values were first seen (Go `addEvidence`). A Result without repeats is unchanged. No shared vector or golden file holds evidence, so none changes; the existing evidence tests (non-empty lists, a DNSKEY from another answer kept out) are unchanged. The `MUST 5` clause of the contract says what evidence carries, not how many times, and mailsec-probe does not read the lists, so this is a bug fix, not a contract change.

**Go-side handling.** `verifier/chain.go::addEvidence`, used for the three kinds. Test: `resolver/memory/alias_test.go::TestHierarchy_EvidenceHoldsEachRecordOnce` (after a wildcard CNAME hop, after a DNAME hop, one NSEC3 in two denials); it failed before the fix on all three.

**dnsdata-js:** `push_evidence` skips a value its list holds; test `tests/resolver/memory/alias.spec.ts` ("evidence holds each record once", the same three cases; all three failed before the fix) (dnsdata-js `f3235f6`). **dnsdata-rs:** `add_evidence` in `verifier/chain.rs`; test `tests/resolver_memory_signed.rs::evidence_holds_each_record_once` (dnsdata-rs `5b97192`). With both fixed, the Result JSON of Go and dnsdata-rs is still byte-for-byte the same over the 137 queries above, now with no repeated value.

**Tracking:** fixed in all three, on main: Go, dnsdata-js, and dnsdata-rs (merged in `39760fc`).

---

## UF-012

### The RRSIG evidence key names the query type, not the covered type

**TS source:** `packages/core/src/verifier/chain.ts:461-463`. Go (`verifier/chain.go::applyRecords`) and dnsdata-rs (`verifier/chain.rs::apply_records`) build the key the same way.

**Observation.** `Evidence.RRSIGs` is keyed by `"<owner>/<rrtype>"`, and its doc says the key keeps signatures separable per RRset. The type in the key is the type of the query whose answer carried the RRSIG, not the type the RRSIG covers. Examples from the resolver/memory test hierarchy:

| Key today | RRSIG covers | Key if it named the covered type |
|---|---|---|
| `www.example.test./DS` | NSEC (the denial of DS at a non-cut name) | `www.example.test./NSEC` |
| `www.example.test./MX` | NSEC (NODATA) | `www.example.test./NSEC` |
| `alias.example.test./A` | CNAME | `alias.example.test./CNAME` |
| `<hash>.example.test./DS` | NSEC3 | `<hash>.example.test./NSEC3` |

So a consumer cannot tell from the key which RRset a signature belongs to, and RRSIGs over different RRsets at one owner, carried in answers to different queries, land under different keys. Note that a fix also merges entries: `www.example.test./DS` and `www.example.test./MX` above would become one key.

**Decision.** The owner chose to fix it (2026-12-03). The fix changes the keys of the JSON `evidence.rrsigs` object, which callers may match on, so it is a visible change of output shape, recorded under "Changed" in the changelog. mailsec-probe, the primary consumer, does not read the evidence lists (its DESIGN only says they are forwarded), and no shared vector holds evidence.

**Fix.** The key is `<owner>/<covered type>`, the type taken from the RRSIG itself (the handler's type covered, written as in presentation, `TYPE<n>` for an unknown type). An RRSIG whose value does not parse keeps the query type, the key used before. Values and their order are unchanged; signatures over one RRset that came in answers to different queries now share a key.

**Go-side handling.** `verifier/chain.go::applyRecords` with `rrsigCoveredMnemonic`. Test: `resolver/memory/alias_test.go::TestHierarchy_EvidenceRRSIGKeyNamesTheCoveredType` (a CNAME answer, NODATA and no-DS proven by NSEC, NXDOMAIN proven by NSEC3; every value's first field must equal the type in its key; all four failed before the fix).

**dnsdata-js:** `rrsig_covered_mnemonic` in `verifier/chain.ts`; test `tests/resolver/memory/alias.spec.ts` ("the RRSIG evidence key names the covered type", the same four cases; all four failed before the fix) (dnsdata-js `f75801e`). **dnsdata-rs:** `rrsig_covered_name` in `verifier/chain.rs`; test `tests/resolver_memory_signed.rs::evidence_rrsig_key_names_the_covered_type` (dnsdata-rs `9e5e51d`, merged into main in `0e9e038`). With both fixed, the Result JSON of Go and dnsdata-rs is still byte-for-byte the same over the 137 signed-hierarchy queries of UF-011.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs (all on main).

---

## UF-013

### A value its handler rejects encodes to no RDATA

**TS source:** `packages/core/src/zone/dns_zone.ts` (`ResourceRecord.get_wire_body`), which does not have the fault (see below). Go: `zone/rr.go::WireBodyWith`; dnsdata-rs: `zone/rr.rs::ResourceRecord::wire_body`.

**Problem.** The RDATA decoder accepts a DNSKEY or CDNSKEY without key data, a DS or CDS without digest, and an NSEC3 without next hashed owner, and presents them as `257 3 13 `, `12345 13 2 ` and `1 0 0 - ` (nothing after the last field). The handler factories reject those values (`ParseDNSKey`, `ParseDS`, `ParseNSEC3` fail), so the record has no handler, and `WireBodyWith` then fell through to its end and returned nil without writing anything: the record encoded to no RDATA at all, not even an RDLENGTH. Decoding that empty output again fails ("rdata length 0"). Found by mutating the shared round-trip vectors (a malformed-input test in dnsdata-rs); Go and dnsdata-rs behaved the same. This continues UF-004, which made the built-in encoders fail on a malformed value; types encoded through a registered handler were left out.

**Fix.** When the registry has a factory for the type, the factory rejects the value, and the record carries no received RDATA octets, `WireBodyWith` fails with `ErrRDataFormat` (`<TYPE> value does not parse: "<value>"`) and writes nothing. A record that carries the octets it was received as still writes them, as before. The presentation is unchanged: the decoder still reads such RDATA and gives the same value. No shared vector changes.

**Go-side handling.** `zone/rr.go::WireBodyWith`. Test: `dnssec/handlers_test.go::TestWireBody_EmptyKeyDigestOrHashIsAnError` (DNSKEY, CDNSKEY, DS, CDS, NSEC3; it failed before the fix). The check covers every type with a registered factory, the zone handlers included: of the zone handler cases that dnsdata-rs compares with Go, the 43 rejected values (SSHFP with odd hex, CERT with bad base64, URI unquoted, …) now fail instead of encoding to nothing.

**dnsdata-rs:** the same check in `ResourceRecord::wire_body`; test `tests/dnssec_records.rs::wire_body_of_an_empty_key_digest_or_hash_is_an_error` (the five cases above; it failed before the fix) (dnsdata-rs `0c238e5`, merged into main in `0e9e038`). Its golden file of Go's zone handlers was regenerated from Go with the fix (only the 43 `error` flags changed), and the mutated round-trip vectors no longer drift on DNSKEY, DS or NSEC3.

**dnsdata-js:** the fall-through itself is absent. A handler factory there throws when it rejects a value instead of returning null, so no type with a registered factory falls through to writing nothing; the error reaches the caller of `get_wire_body`. On the five cases the NSEC3 handler already threw `DNSZonePresentationFormatError`, but the DNSKEY / CDNSKEY / DS / CDS handlers accepted the empty key or digest and wrote back the four octets the value was read from (pinned by `dac5f4d`, no source change). RFC 4034 §2.1 / §5.1 give the Public Key and Digest fields no minimum length, so that was not wrong on the wire.

**Decision:** align on Go. An empty key or digest has no use, so all three reject it. dnsdata-js `DNSKey` and `DNSRR_DS` now read the value as Go's `ParseDNSKey` / `ParseDS` do (trimmed, at least one character after the third field) and throw `DNSZonePresentationFormatError` otherwise; test `tests/dnssec/registry.spec.ts` ("get_wire_body of an empty key, digest or next hashed owner") expects all five cases to throw and write nothing (dnsdata-js `1f795cb`, CHANGELOG Changed).

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs (all on main).

---

## UF-014

### Domain names are neither written nor read with RFC 1035 §5.1 escapes

**TS source:** `packages/core/src/wire/dns_wire.ts` (`parse_domain_name` writes a label's octets as they are; `encode_domain_name` splits at every `.` and copies the rest). Go: `wire/name_decompress.go::ParseDomainName`, `wire/name.go::domainNameToWire`; dnsdata-rs: `wire/name_decompress.rs::parse_domain_name`, `wire/name.rs::name_octets_to_wire`.

**Problem.** RFC 1035 §5.1 writes a label octet that is special in master files with a backslash: `\.` for a dot inside a label, `\X` for other special characters (`"`, `(`, `)`, `;`, `\`, and in common practice `@` and `$`), and `\DDD` for an octet that is not printable. None of the three siblings does this in either direction. The decoder writes each label octet as it is, and the name encoder splits at every `.` and copies the other octets, `\` included. So a name holding such an octet does not survive decode → encode. Measured with the NS RDATA `03 'a' <octet> 'b' 00` for each of the 256 octets (case folding aside):

| Octets that change | Go | dnsdata-js | dnsdata-rs |
|---|---|---|---|
| white space 0x09–0x0d, 0x20: the value is cut at the white space, giving the RDATA `01 'a'`, a name with no root label | 6 | 6 | 6 |
| `.` 0x2e: read back as two labels `a` and `b` | 1 | 1 | 1 |
| 0xa0: dnsdata-js holds 0x80–0xff as the code points U+0080–U+00FF, and U+00A0 is white space to its value parsers | — | 1 | — |
| 0x80–0xff: dnsdata-rs presents a name as a Rust `String` (UTF-8), so each such octet becomes U+FFFD and is encoded back as `ef bf bd` | — | — | 128 |
| **total of 256** | **7** | **8** | **135** |

Octets that are special but not white space or `.` (`"`, `(`, `;`, `\`, 0x00–0x08, 0x7f, …) survive today only because neither side escapes; written into a zone file, the same text reads differently (`;` starts a comment), and a zone-file name with an escape, such as `a\.b.`, is read as the labels `a\` and `b`. Found by mutating the shared round-trip vectors (the malformed-input test of dnsdata-rs; the mutants now drift on these names only).

**Where the values show.** Every presented name: RDATA values, owner names, and the names in the `Result` JSON (`qname`, the zones of `chain`, the keys and values of `evidence`). For an octet above 0x7f the JSON already differs between the siblings: Go's `json.Marshal` writes an invalid UTF-8 octet as U+FFFD, and dnsdata-rs writes the U+FFFD of its string, so Go and dnsdata-rs agree (`"a�b."` as raw UTF-8), while dnsdata-js writes the code point (`0x80` → `c2 80`, `0xe9` → `c3 a9`).

**Shared vectors.** None of the names in `testdata/` holds such an octet (`rdata_roundtrip.json`, `rdata_bounds.json`, `signed/*.zone`, `signed/cases.json`, `bind/case.example.zone`: the only `\`, `"` or `@`-like characters are in TXT / SVCB values and the RFC 3597 `\#` form). So escaping would change no shared vector and no Result JSON of the shared signed cases; only names that hold such octets change.

**A fix, if taken.** Present each label octet outside 0x21–0x7e as `\DDD` and the special ones as `\X`, and read `\X` and `\DDD` in names wherever a name is parsed (the zone readers, the record values, the query name). Then all three present the same ASCII text for any name, the dnsdata-rs U+FFFD and the dnsdata-js code points both go away, and every name survives decode → encode. Character-strings (TXT and the like) are not part of this item.

**dnsdata-rs and U+FFFD.** The U+FFFD of dnsdata-rs is not fixed on its own: a Rust `String` cannot hold Go's raw octets, so the only way to present the same text is the escaped form above. Until this item is decided, dnsdata-rs replaces each octet above 0x7f in a presented name with U+FFFD, which matches Go's JSON but not Go's presentation string or wire.

**Decision (owner, 2026-12-03).** Fix it in all three as above: present `.` and `\` as `\.` and `\\`, and white space, other octets outside 0x21–0x7e and 0x80–0xff as `\DDD`; read `\X` and `\DDD` wherever a name is read. The other master-file specials (`"`, `(`, `)`, `;`, `@`, `$`) are left as they are: they survive decode → encode, since only `.` and `\` mean anything to the name encoder.

**Go-side handling.** `wire/escape.go` (`SplitLabels`, `UnescapeLabel`, `IsFullyQualified`, `ErrBadEscape`); the decoders (`ParseDomainName`, `WireToDomainName`) escape, the encoder (`DomainNameToWire*`) reads escapes and counts the label length in octets. Every place that split a name at `.` or tested for a final `.` uses the helpers: `dnssec/canon.go`, `zone/canonical.go` (which compares the unescaped octets, as RFC 4034 §6.1 does), `zone/strict.go`, `dnssec/signer/nsec.go`, `verifier/chain.go`, `verifier/leaf_negative.go`, `resolver/memory/index.go`. Tests `wire/escape_test.go` (every octet of `a<octet>b` survives decode → encode and is presented in 0x21–0x7e; the escapes read; bad escapes; a label of 63 escaped octets) and `dnssec/canon_test.go::TestCompareCanonicalNames_Escapes` (the RFC 4034 §6.1 order with `\001` and `\200`, and a label holding `\.`). The shared vectors are unchanged and pass. CHANGELOG Changed.

**dnsdata-js.** The same shape: `wire/escape.ts` (`split_labels`, `unescape_label`, `is_fully_qualified`, `escape_label`) and `DNSWireBadEscapeError`; `parse_domain_name` and `wire2domain_name` escape (so 0x80–0xff, U+0080–U+00FF code points before, are `\DDD`), `encode_domain_name` reads escapes and counts octets. The places of the Go list: `dnssec/dnssec_util.ts`, `zone/canonical.ts` (unescaped octets, ASCII letters only lower-cased), `zone/strict.ts` (`qualify`, `absolute`), `dnssec/signer/names.ts` (`labels_of`), `verifier/chain.ts` (`descendant_zones`), `verifier/leaf_negative.ts` (`ancestors_of`, `canon_labels_trim`), `verifier/verifier.ts` (`normalize_qname`), `resolver/memory/names.ts`. Tests `tests/wire/escape.spec.ts` (the cases of `wire/escape_test.go`) and the escapes case in `tests/dnssec/dnssec_util.spec.ts`; with the helpers in place and the codec and canon not yet changed, 22 of them failed. CHANGELOG Changed.

**dnsdata-rs.** The same shape: `wire/escape.rs` (`split_labels`, `unescape_label`, `is_fully_qualified`) and `wire::Error::BadEscape`; the decoders escape instead of turning octets above 0x7f into U+FFFD, the encoder reads escapes. The same places as in Go (`dnssec/canon.rs`, `zone/canonical.rs`, `zone/strict.rs`, `dnssec/signer/nsec.rs`, `verifier/chain.rs`, `verifier/leaf_negative.rs`, `resolver/memory/index.rs`). The two malformed-input tests that were ignored for this item (`label_octets_survive_a_round_trip`, `rdata_round_trip_is_stable`) failed before the change (135 octets; 93 drifting mutants) and now run and pass; the escape tests of `wire/escape_test.go` are in `tests/wire_name.rs`, the canon case in `tests/dnssec_records.rs`. The Go presentation golden file regenerated from Go with this change differs in two SVCB targets only (`1 a\032b.`, `1 \255A.`), and the zone-reader test that Greek capitals fold in canonical order now expects them not to (ASCII only, as Go). The verifier, signer and zone-handler comparisons with Go are unchanged. CHANGELOG (dnsdata-rs `4710940`, merged into main in `fa36539`).

**A final escaped dot (second step, owner 2026-12-03, before the 0.15.0 release).** The first step left the checks for an absolute name by its final `.` outside the paths above, which took the `.` of `a\.` for the root label: the query builder (`ensureFQDN`; `a\.` was sent without its root label), the strict reader's `$ORIGIN`, the legacy reader's owner qualification, the signer's key-owner and apex checks, the memory authority's apex check, and `EqualCanonicalNames` (`x\.` and `x\..` were different names, `x\.` and `x\` the same). All use `IsFullyQualified` or the new `wire.TrimFinalDot` now, in all three. Tests: Go `fqdn_test.go` in `wire`, `dnssec`, `dnssec/signer`, `zone` and `resolver/memory` (`a\.`, `a\\.`, `a\\\.`; the query is compared as a whole message, since a name without its root label still parses, ended by the 0x00 high octet of QTYPE); dnsdata-js `tests/wire/fqdn_escape.spec.ts`; dnsdata-rs `tests/fqdn_escape.rs`. They failed before the change in each sibling (Go: every package; dnsdata-js 10; dnsdata-rs 7). The golden comparisons with Go and the shared vectors are unchanged. Go `fc92271`, dnsdata-js `2cb5ad6`, dnsdata-rs `cc82288`, merged into main in `35021d9`. Left alone: the NSEC3 owner hash (`dnssec/nsec3`), whose first label is base32hex, and the DoT client's TLS server name in dnsdata-rs, which is a host name, not a presentation name.

**Tracking:** decided; fixed in Go, dnsdata-js and dnsdata-rs (all on main).

---

## UF-015

### The caller's deadline on a DoH or DoT query is reported as a resolver error

**TS source:** `packages/core/src/verifier/chain.ts` (`load_records`), which does not have the fault (see below). Go: `resolver/doh/client.go::sendOne`, `resolver/dot/client.go::queryOne`; dnsdata-rs: `dnsdata-net` (the DoH, DoT and auth clients).

**Problem.** The verifier turns a resolver error into `ErrChainTimeout` when the error chain holds `context.DeadlineExceeded` or `context.Canceled` (`verifier/chain.go::loadRecords`), and into `ErrResolver` otherwise. The DoH client wrapped the failure of `http.Client.Do` and of the body read with `%v`, and the DoT client wrapped the dial, `SetDeadline` and exchange failures with `%v`, so the context's error never reached the chain: a validation cut short by the caller's deadline on DoH or DoT came back as `ErrResolver`, unlike the auth client (UP-022) and unlike dnsdata-rs and dnsdata-js. In DoT the connection's deadline is the caller's when that is earlier, so the read fails with a plain `i/o timeout` that carries no context error at all.

Wrapping the inner error with `%w` alone would go too far the other way: the HTTP client's own timeout (`http.Client.Timeout`, 10s per provider by default) fails with an error that also matches `context.DeadlineExceeded`, and that is a provider failure, not the caller's deadline.

**Fix.** Both clients wrap a failed exchange through a small `exchangeErr`: when the caller's context is done, its error is wrapped with `%w` (the transport's error stays in the text); otherwise the cause is text only, as before. In DoT a deadline that has passed counts as done even before the context's timer has marked it, since the connection's deadline and the context's fall at the same instant. The sentinels (`ErrDoH`, `ErrDoT`, `ErrAllProvidersFailed`, `ErrAllServersFailed`) are unchanged.

**Go-side handling.** `resolver/doh/client.go`, `resolver/dot/client.go`. Tests `TestClient_CallerDeadlineIsAChainTimeout` in `resolver/doh/client_test.go` and `resolver/dot/client_test.go`: a provider / server that does not answer; with a caller deadline, `Validate` returns `ErrChainTimeout` wrapping `context.DeadlineExceeded` (it failed before the fix with `ErrResolver`); with only the client's own timeout, the error is not `context.DeadlineExceeded`.

**dnsdata-rs:** not affected. Its verifier maps the caller's deadline to `ChainTimeout` for the DoH, DoT and auth clients alike, and a client's own timeout to a transport error.

**dnsdata-js:** not affected. Its verifier checks the caller's `AbortSignal` (`signal.aborted`) whatever the error, so the caller's deadline is `VerifierChainTimeoutError`; the DoH client's own timeout is wrapped in `DoHTransportError` and stays `VerifierResolverError`. (Another fault of the deadline in its DoH client, once the header has arrived, is UF-045.) Test `tests/resolver/doh/resolve.spec.ts` ("DoH query cut short, through the verifier") pins both (dnsdata-js `042a48d`, no source change).

**Tracking:** fixed in Go (on main); dnsdata-rs and dnsdata-js not affected.

---

## UF-016

### `NewRRSig` counts dots for the RRSIG Labels field

**TS source:** `packages/core/src/dnssec/rrsig.ts` (the signing constructor of `RRSig`), used by `DNSSecZone.sign_rr`. Go: `dnssec/rrsig.go::NewRRSig`, used by `dnssec/zone.go::Zone.SignRR`; dnsdata-rs: `dnssec/rrsig.rs::Rrsig::new`.

**Problem.** RFC 4034 §3.1.3 sets the RRSIG Labels field to the number of labels of the owner name without the root label and without a leading `*`. Both constructors set it to the number of dots instead: right for an ordinary name, but 1 for the root (should be 0) and one too many for a wildcard owner (`*.example.` gave 2, should be 1). A validator rebuilds the wildcard owner only when Labels is smaller than the label count of the answer's owner, so an RRSIG made at `*.example.` did not verify the answer `x.example.` synthesised from it. The zone signers (`dnssec/signer` in Go, `dnssec/signer` in dnsdata-js) compute Labels correctly (`rrsigLabels` / `rrsig_labels`) and were not affected; the older constructor had been left as it was (UP-013). dnsdata-rs wrote `Rrsig::new` to the RFC from the start.

**Fix.** The constructors compute Labels as the signers do. Callers that override Labels afterwards (the wildcard tests that sign a synthesised answer directly) are unchanged.

**Go-side handling.** `dnssec/rrsig.go` (`rrsigLabels` beside `NewRRSig`). Test `dnssec/rrsig_test.go::TestNewRRSig_LabelsFollowRFC4034`: Labels of `.`, `example.`, `www.example.`, `*.example.`, `*.a.example.` (0, 1, 2, 1, 2), and an RRSIG that `SignRR` makes at `*.example.` verifies the synthesised `x.example./A`; it failed before the fix on the root, both wildcards and the verification. `verifier/wildcard_test.go` overrides Labels and passes unchanged.

**dnsdata-js:** the same in `dnssec/rrsig.ts`; test `tests/dnssec/dnssec_zone.spec.ts` ("RRSig Labels when signing", the same cases; four failed before the fix) (dnsdata-js `3a19c8e`); CHANGELOG Fixed.

**dnsdata-rs:** not affected (`Rrsig::new` follows the RFC).

**Tracking:** fixed in Go and dnsdata-js (on main); dnsdata-rs not affected.

---

## UF-017

### A DS RRset with no usable DS is Bogus, not Insecure

**TS source:** `packages/core/src/verifier/chain.ts` (the descent into a child zone). Go: `verifier/chain.go::descendInto`; dnsdata-rs: `verifier/chain.rs`.

**Problem.** RFC 4035 §5.2: when a validator supports none of the algorithms in an authenticated DS RRset, there is no supported authentication path from the parent to the child, and the validator treats it as it would an authenticated proof that no DS exists, that is, Insecure. RFC 6840 §5.2 says the same of DS digest types. The verifier matched the child's DNSKEYs against every DS without asking whether it could use the DS at all, so a DS RRset holding only an unknown algorithm (such as 253) or an unimplemented digest type (such as 3, GOST) matched no key: Bogus, `ds-mismatch`. A DS of a registered algorithm the library cannot verify (Ed448, 16) did match its key, since the digest needs no public key; the DNSKEY RRset then failed with an unsupported-algorithm error, and `Validate` returned that error with an Indeterminate result.

The DNSKEY side has no further hole of the same kind: once a usable DS has authenticated a key, the zone must sign each RRset with that key's algorithm (RFC 4035 §2.2), so an RRset signed only with algorithms the library lacks is not a missing path and keeps today's answer.

**Fix.** Narrow: only when every DS of the RRset parses and none has both an implemented algorithm and an implemented digest type, the delegation is Insecure, with the reason code `no-ds` (the code of a proven absence of DS, which RFC 4035 §5.2 makes it equal to; no new code) and an `insecureReason` that names the DS RRset. One usable DS keeps the usual checks: it authenticates a key, or the delegation is Bogus as before (`ds-mismatch` when it matches no key). The JSON shape of a Result is unchanged. Go adds `dnssec.SupportsAlgorithm` and `dnssec.SupportsDigestType` (algorithms 5, 7, 8, 10, 13, 14, 15; digest types 1, 2, 4).

**Consumers.** mailsec-probe sees Insecure (`no-ds`) where it saw Bogus (`ds-mismatch`), or a Validate error for an Ed448-only DS, for a domain whose parent publishes only DS records the library cannot use; nothing changes for a domain with one usable DS.

**Go-side handling.** `verifier/chain.go` (`dsSetUnusable`, checked after the DS RRset verifies), `dnssec/dnskey.go`, `dnssec/ds.go`. Test `verifier/ds_support_test.go::TestValidate_DSWithoutSupportedAlgorithm`: unknown algorithm only, unknown digest type only, both, and an Ed448 key with its DS are Insecure `no-ds` at the child (the first three failed before the fix as Bogus `ds-mismatch`, the last with an unsupported-algorithm error); a usable DS beside an unknown one is Secure, a usable DS after one of an unknown digest type that names the same key is Secure, and a usable DS that matches no key beside an unknown one is still Bogus `ds-mismatch`.

**dnsdata-js:** the same in `verifier/chain.ts` (`ds_set_unusable`; an unusable DS is also left out of the key match). What is usable differs by implementation: dnsdata-js verifies Ed448 (Node's crypto), so an Ed448-only DS stays signed there; the test uses algorithm 12 (ECC-GOST) for the unimplemented-key case. Before the fix dnsdata-js was worse off than Go for an unknown digest type: `DNSRR_DS.verify_digest` throws, so a DS of an unknown digest type whose key tag and algorithm named a key made `validate()` reject with a plain `Error`, even when a usable DS followed it. Test `tests/verifier/ds_support.spec.ts` (the same seven cases; five failed before the fix) (dnsdata-js `f03d556`); CHANGELOG Fixed.

**dnsdata-rs:** the same in `verifier/chain.rs` (`ds_set_unusable`), with `dnssec::supports_algorithm` and `dnssec::supports_digest_type` (the same sets as Go). Test `tests/verifier_ds_support.rs` (the same seven cases, and the two predicates; it failed before the fix). The verifier golden from Go (`tests/data/go_verifier_results.json`) was regenerated: its `ds-unknown-algorithm` scenario is now Insecure `no-ds`, and a new `ds-digest-wrong` scenario (a DS whose digest matches no key) keeps `ds-mismatch` covered; 16 scenarios, 89 cases, all equal (dnsdata-rs `b6f69f8`, merged into main in `139ef2d`).

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs (all on main).

---

## UF-018

### The default DoH providers come in a different order in dnsdata-js

**TS source:** `packages/core/src/resolver/doh/client.ts` (`default_providers`). Go: `resolver/doh/client.go::DefaultProviders`; dnsdata-rs: `dnsdata-net` (the DoH client's default providers).

**Problem.** Go changed its default order to Cloudflare, Google, Quad9 (`3a8b8a4`, 2026-05-19, "default provider order Cloudflare -> Google -> Quad9"), and the change was not carried to dnsdata-js, which kept Google, Cloudflare, Quad9. A `DoHClient` without `providers` (and the js CLI) asked a different provider first than Go's for the same query; with failover the answers rarely differ, but which provider sees the queries, and its latency and rate limits, did.

**Fix.** dnsdata-js lists Cloudflare, Google, Quad9, as Go does.

**dnsdata-js:** `default_providers()` and the comments that named the order (`resolver/doh/client.ts`, `cli/root_anchor_updater.ts`). Test `tests/resolver/doh/client.spec.ts` ("default_providers lists Cloudflare, Google, then Quad9"; it failed before the fix) (dnsdata-js `ae41d9d`); CHANGELOG Changed.

**dnsdata-rs:** affected only in that it must keep the same order, which it does: its defaults are Cloudflare then Google, without Quad9 (whose endpoint does not answer HTTP/1.1 or cross-origin requests; DESIGN.md §5).

**Tracking:** fixed in dnsdata-js (on main); Go is the reference; dnsdata-rs has the same order.

---

## UF-019

### `no-ds` named three kinds of insecure delegation

**TS source:** `packages/core/src/verifier/negative.ts`, `verifier/chain.ts`, `verifier/reason.ts`. Go: `verifier/negative.go`, `verifier/chain.go`, `verifier/reason.go`; dnsdata-rs: `verifier/negative.rs`, `verifier/chain.rs`, `verifier/reason.rs`.

**Problem.** An Insecure verdict at a delegation carried the reason code `no-ds` in three cases of different strength: (1) the parent proved with an NSEC, or with an NSEC3 matching the child's name, that the child has no DS; (2) an NSEC3 with the Opt-Out flag covers the child's name, which proves only that no signed delegation exists in that span (RFC 5155 §6), not whether a DS exists, and is treated as insecure by RFC 5155 §9.2; (3) the DS RRset exists but holds no DS of an implemented algorithm and digest type (RFC 4035 §5.2, RFC 6840 §5.2; UF-017). A caller could tell them apart only from the text of `insecureReason`, which is not meant to be parsed.

**Fix.** Two new codes: `opt-out` for (2) and `ds-unsupported` for (3); `no-ds` keeps (1). Each maps to the same sentinel as `no-ds` (Go `ErrNoDS`, dnsdata-js `VerifierNoDSError`, dnsdata-rs `Error::is_no_ds()`), so a caller that checks the sentinel sees no change. The verdict, `insecureAt` and `insecureReason` are unchanged; only the `reasonCode` value changes. The proof functions return the code with the reason, so the code does not depend on the text. dnsdata-rs marks `ReasonCode` `#[non_exhaustive]`, so later codes do not break an exhaustive `match`.

**Consumers.** mailsec-probe sees `opt-out` or `ds-unsupported` where it saw `no-ds` for those delegations; sentinel checks are unaffected.

**Go-side handling.** `proveNoDS` / `proveNoDSWithNSEC3` return `(code, reason)`; `noDSDescent` carries the code; the `dsSetUnusable` branch uses `CodeDSUnsupported`. Tests: `verifier/negative_test.go` (an Opt-Out NSEC3 gives `opt-out` and `Err()` wraps `ErrNoDS`; a matching NSEC3 gives `no-ds`), `verifier/ds_support_test.go` (the UF-017 cases expect `ds-unsupported`). Shared vector `www.insecure.test.` pins `no-ds` for an NSEC proof.

**dnsdata-js:** the same; `no_ds_proof()` returns `{ code, reason }`, the existing `prove_no_ds*` functions keep their types. Tests `tests/verifier/ds_support.spec.ts` and an Opt-Out case.

**dnsdata-rs:** the same, with `ReasonCode::OptOut` / `ReasonCode::DsUnsupported` and `#[non_exhaustive]`. The verifier golden from Go gains an Opt-Out scenario (`nsec3-opt-out`, Insecure `opt-out`), and its `ds-unknown-algorithm` scenario is now `ds-unsupported`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs (all on main).

---

## UF-020

### An RRSIG could authenticate a name outside its signer's zone

**Problem.** `CheckRRSIG` verified an RRSIG over the owner name rebuilt from its Labels field without asking whether the RRset's name and that owner are within the signer's zone (RFC 4035 §5.3.1; draft-zhang-dnssec-wildcard-validation-03 §4.1; "Mind the Gap", arXiv 2512.11431). A caller that holds the DNSKEYs of several zones in one `dnssec.Zone` could accept data at a name in a parent zone signed by a child zone's key. The verifier already rejected data of this shape.

**Fix.** `signerContains` (`dnssec/sigcheck.go`) checks both names before the key lookup. Tests: `dnssec/containment_test.go`, `resolver/memory/signer_containment_test.go`.

---

## UF-021

### The verifier used keys it had not verified

**Problem.** Three ways for a DNSKEY to sign a zone's data without being in the RRset that chained to the DS: `zone.Zone` kept RRsets apart by the exact spelling of the owner name while the verifier compared names without regard to case; the child zone could look up DS records in the parent that had not been verified; and a DNSKEY query at an apex asked for the keys a second time.

**Fix.** `internal/dnsname` gives a name one spelling, by which `zone.Zone` keeps its RRsets and all packages compare names. `withVerifiedKeys` keeps only the keys of the verified RRset, `applyRecords` adds none to them, and the child zone has no parent pointer. Tests: `resolver/memory/key_identity_test.go`.

---

## UF-022

### Denial and wildcard proofs from records that prove nothing

**Problem.** The proofs used the Labels field of an RRSIG that had not verified, an NSEC that shows an empty non-terminal, an NSEC expanded from a wildcard, the parent's records below a delegation or a DNAME, an Opt-Out NSEC3 without the closest encloser proof, and a type bitmap for a query of type `*` (RFC 4035 §5.3.4, §5.4; RFC 5155 §8; RFC 6840 §4). A query about the name itself, of type CNAME or `*`, was decided at the target of an alias, and the parent's NSEC answered a query for the NSEC at a delegation.

**Fix.** `verifier/negative.go`, `leaf_negative.go` and `wildcard.go` check what each record can prove, and `chain.go` decides a query about the name itself at that name; see the CHANGELOG for the verdicts that change. Tests: `resolver/memory/wildcard_proof_test.go`, `denial_proof_test.go`, `denial_forged_test.go`, `query_type_test.go`.

---

## UF-023

### What a Result says about a record was the text received

**Problem.** A record in presentation form can hold more than the RDATA it encodes to. RRSIG dates outside 32 bits were compared as written and signed as cut (in dnsdata-js the same held for every number of a record); the target of an alias and `AnswerRecord.Value` were read from the text; and the TTL was the one received, not bounded by the signed one (RFC 4035 §5.3.3). Except for the TTL this needs a resolver or cache that passes text.

**Fix.** `parseDatetime` rejects dates out of range, and `verifier/signed.go` derives the target, the value, the names and the TTL from the verified data. Tests: `resolver/memory/answer_signed_test.go`.

---

## UF-024

### A truncated response was used as if it were complete

**TS source:** `packages/core/src/resolver/message.ts`, `resolver/{doh,dot,auth}/client.ts`. Go: `resolver/internal/message`, `resolver/{doh,dot,auth}`; dnsdata-rs: `dnsdata/src/resolver/message.rs`, `dnsdata-net`, `dnsdata-wasm`.

**Problem.** Only the UDP path of the auth client looked at the TC flag. A response with the flag over DoH (RFC 8484 §10 allows it), DoT or TCP, or from a resolver written in JavaScript in dnsdata-wasm, was read as a complete one. The verifier cannot tell a record that was cut off from one that does not exist, so a DNSKEY answer without its keys, or an answer without its RRSIG, was Bogus, and a missing denial proof Indeterminate or Bogus, also below an insecure delegation. The DoH client did not ask the next provider, and with a cache the truncated answer stayed in it. No such response was found to make a verdict Secure or Insecure that should not be: every record is still verified.

**Fix.** `ToResponse` returns an error for a response with the flag, whatever it carries (RFC 2181 §9), so `Validate` returns `ErrResolver` and nothing is cached. The DoH, DoT and TCP clients take such a response as a failure of that server (`ErrTruncated`) and try the next one; a truncated UDP reply is first retried over TCP, as before. `Query` and `QueryRaw` therefore no longer return a response with the flag set. Tests: `resolver/internal/message/message_test.go`, `resolver/{doh,dot,auth}/truncated_test.go`.

**dnsdata-js:** the same, with `DoHTruncatedError`, `DoTTruncatedError` and `AuthTruncatedError`. Tests in `tests/resolver/{doh/resolve,dot/client,auth/resolver_auth}.spec.ts`.

**dnsdata-rs:** the same, with `is_truncated()` on the errors of `dnsdata-net`; in dnsdata-wasm `dohResolver` tries the next provider (`DoHTruncatedError`), and a JavaScript resolver's truncated message is a `VerifierResolverError`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.22.0.

---

## UF-025

### A DNSKEY that is not a zone key verified signatures

**TS source:** `packages/core/src/dnssec/dnssec_zone.ts::check_rrsig`. Go: `dnssec/sigcheck.go`; dnsdata-rs: `dnsdata/src/dnssec/sigcheck.rs`.

**Problem.** The keys tried against an RRSIG were chosen by signer, key tag and algorithm. RFC 4035 §5.3.1 also requires the matching DNSKEY to have the Zone Key flag set, RFC 4034 §2.1.1 says that a key without it MUST NOT be used to verify RRSIGs that cover RRsets, and §2.1.2 that a key whose protocol is not 3 MUST be treated as invalid. None of the three looked at either field. The key had to be in a DNSKEY RRset that itself verified, or to match a DS or trust anchor, so this could not be used without the zone's keys.

**Fix.** `Zone.CheckRRSIG` leaves such keys out of the candidates in every key mode, so an RRSIG made by one is `SigNoMatchingKey`, and the RRset is Bogus (`no-matching-key`) when no other RRSIG verifies. That includes a key matched by the DS or a trust anchor. Other keys of the zone are not affected. `FindDNSKeys`, `Result.Chain` and the evidence still list every DNSKEY. Tests: `dnssec/zonekey_test.go`, `verifier/zonekey_test.go`.

**dnsdata-js:** the same (`dnssec/sigcheck.ts::signs_zone_data`). Tests in `tests/verifier/verifier_ksk_auth.spec.ts`.

**dnsdata-rs:** the same (`Dnskey::signs_zone_data`). Tests in `tests/{dnssec_zone,verifier_keyauth}.rs`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.22.0.

---

## UF-026

### NSEC3 hashing was not limited

**TS source:** `packages/core/src/verifier/negative.ts::nsec3_candidates`, `packages/core/src/verifier/nsec3_hashes.ts`. Go: `verifier/negative.go::nsec3Handlers`, `verifier/nsec3_hashes.go`; dnsdata-rs: `dnsdata/src/verifier/negative.rs::nsec3_candidates`, `dnsdata/src/verifier/nsec3_hashes.rs`.

**Problem.** A denial proof hashed each ancestor of the name with the parameters of each NSEC3 in the response, before a signature was checked, and did so again for every name of the walk. The Iterations field goes up to 65,535, and nothing limited the number of hashes. A response with many such records could keep a CPU busy for seconds or more, whether or not it was signed.

**Fix, the number of hashes.** One validation computes at most 3,000 hashes, each (name, iterations, salt) once. The answers of signed zones need fewer: the NSEC3s of a zone share one set of parameters, so what is hashed is the query name, its ancestors and a wildcard, at most 129 names, at each of the 11 names of the longest alias chain followed, 1,419 in all, or twice that while a zone replaces its parameters and has both sets. (PowerDNS Recursor limits the same number, to 600 for a query.) Past the limit no NSEC3 is used in a proof, those already hashed included. A name is tested against all the NSEC3s at hand or against none, so the count and the verdict do not depend on the order of the records. The records are looked up by owner hash, not compared one by one with each ancestor. Tests: `resolver/memory/nsec3_hash_limit_test.go`, with the same counts in every sibling.

**Fix, the iterations.** An NSEC3 with more than 50 iterations is left out of the candidates of every proof, unhashed. RFC 9276 §3.2 lets a validator ignore a response with iterations above its limit; other validators use limits of 50 to 150. Such a record then proves nothing: a denial or a wildcard answer that needs it is Indeterminate or Bogus, and a delegation it would prove to be unsigned is not Insecure. Treating the zone as Insecure, which RFC 9276 also allows, would let an attacker on the path use such a record to pass off unsigned data. Tests: `resolver/memory/nsec3_iterations_test.go`.

**dnsdata-js, dnsdata-rs:** the same. Tests in `tests/resolver/memory/hierarchy.spec.ts` and `nsec3_hash_limit.spec.ts`, and in `tests/resolver_memory_signed.rs` and `resolver_memory_signed/nsec3_hash_limit.rs`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.22.0.

---

## UF-027

### Signature checks were not limited

**TS source:** `packages/core/src/verifier/sig_checks.ts`, `packages/core/src/dnssec/dnskey.ts::verify`. Go: `verifier/sig_checks.go`, `dnssec/dnskey.go::Verify`; dnsdata-rs: `dnsdata/src/verifier/sig_checks.rs`, `dnsdata/src/dnssec/crypto.rs`.

**Problem.** Key tags are not unique (RFC 4034 §8), so each RRSIG was checked under every DNSKEY with its tag and algorithm, and every RRSIG of an RRset was checked, once for each use of the RRset. Nothing limited the product, so a zone with many such keys and signatures could keep a CPU busy for minutes.

**Fix, the number of checks.** One validation makes at most 3,000 checks. Counted are, before an RRset is checked, for each of its RRSIGs by the zone the DNSKEYs with its tag and algorithm, and one when there is none; and each comparison of a DNSKEY with a DS or a trust anchor of its tag. A check hashes the whole RRset, so it counts once for each 64 KiB begun of the RRset's records in the form that is signed; nearly all are below that. A signature is checked once over the same RRset under the same keys, by content, also when another answer carries them again. To find out, an RRset with RRSIGs by the zone is hashed in every answer it is looked at in, so what it has beyond the first 64 KiB counts there too, unless the checks made of it count as much. When a record of it does not encode, the records before that one count. The answers of signed zones need fewer: some 10 for a name, and for the longest alias chain some 130 with four signatures on every RRset. With names of the most labels that is 1,240, or 2,442 with two signatures on every RRset, and 2,936 when the server also signs each answer anew. Past the limit the verdict is Bogus (`sig-check-limit`), whatever has verified before: neither Secure nor Insecure can be told when the record left unchecked may be the one that decides. Tests: `resolver/memory/sig_check_limit_test.go`, with the same counts in every sibling.

**Fix, the size of a key.** A check under an RSA key grows with the size of the modulus, and only the size of a DNS message limited that. A key of more than 4096 bits, the most RFC 3110 §2 and RFC 5702 §2 allow, now verifies no signature. Test: `dnssec/name_class_test.go`.

**dnsdata-js, dnsdata-rs:** the same.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.22.0.

---

## UF-028

### The root as the closest encloser of a name denied with NSEC

**TS source:** `packages/core/src/verifier/leaf_negative.ts::closest_encloser_nsec`. Go: `verifier/leaf_negative.go::closestEncloserNSEC`; dnsdata-rs: `dnsdata/src/verifier/leaf_negative.rs`.

**Problem.** The closest encloser was the longest ancestor shared with the owner or the next name of the covering NSEC, kept only when it had a label. For a name whose top label does not exist it is the root, so the denial failed and the verdict was Indeterminate. With NSEC3 it was right.

**Fix.** The root counts as an ancestor. Tests: `nope.`, `a.nope.` and `zz.` in `resolver/memory/denial_proof_test.go`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.22.0.

---

## UF-029

### A query of type DS at a signed delegation

**TS source:** `packages/core/src/verifier/chain.ts`. Go: `verifier/chain.go::validateOneHop`, `descendInto`; dnsdata-rs: `dnsdata/src/verifier/chain.rs`.

**Problem.** The label walk descends into every zone on the way to the query name, that of the name itself too, and then looked for the DS there. The DS is data of the parent (RFC 4035 §2.4) and has no RRSIG by the child, so the verdict was Bogus (`no-rrsig`). With `CutBySigner` it was Secure.

**Fix.** A query of type DS ends in the parent. Where there is no DS, nothing changes: an unsigned delegation is Insecure. Tests: `child.test./DS` and others in `resolver/memory/denial_proof_test.go`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.22.0.

---

## UF-030

### A query of type RRSIG

**TS source:** `packages/core/src/verifier/chain.ts::resolve_leaf`. Go: `verifier/chain.go::resolveLeaf`; dnsdata-rs: `dnsdata/src/verifier/chain.rs`.

**Problem.** RRSIGs in the answer to a query of type RRSIG were looked up as an RRset that must be signed. An RRSIG never is (RFC 4035 §2.2), so the verdict was Bogus for a correct answer.

**Fix.** The verdict is Indeterminate: nothing says whether the RRSIGs are those of the zone. A denial is decided as before. Tests: `resolver/memory/denial_proof_test.go`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.22.0.

---

## UF-031

### A SHA-1 DS next to a SHA-256 one

**TS source:** `packages/core/src/verifier/chain.ts::match_ksk_with_ds`. Go: `verifier/chain.go::matchKSKWithDS`; dnsdata-rs: `dnsdata/src/verifier/chain.rs`.

**Problem.** Every DS of a supported digest type was used. A validator should ignore those of SHA-1 where one of SHA-256 is there (RFC 4509 §3), so that the weaker digest does not decide.

**Fix.** That. A SHA-256 DS of an algorithm the library does not implement does not count, or the delegation would become Insecure. Trust anchors are used as configured. Tests: `verifier/ds_support_test.go`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.22.0.

---

## UF-032

### The answers of one zone were joined

**TS source:** `packages/core/src/verifier/chain.ts`, `packages/core/src/verifier/sig_checks.ts`. Go: `verifier/chain.go::loadAnswer`, `verifier/sig_checks.go`; dnsdata-rs: `dnsdata/src/verifier/chain.rs`, `dnsdata/src/verifier/sig_checks.rs`.

**Problem.** The label walk put the records of every DS answer of a zone, and those of the answer to the query, into one zone. A server may give an RRset other data or signatures in the next answer: one that makes a denial for each query lists other types in the NSEC of the same name, and a CNAME may have a target chosen for each answer. Joined, they are an RRset that no signature covers, so a type that does not exist at a name was Indeterminate, a CNAME Bogus (`sig-invalid`), and `Result.NegativeSOA` missing when the zone was updated in between. The cost of a check also grew with every answer before it.

**Fix.** Each answer is a zone of its own, checked with the verified keys of its zone: an answer carries all that its data or its denial takes (RFC 4035 §3.1, RFC 5155 §7.2). A proof that an answer lacks is no longer completed from the answers before it, so a server that leaves records out can get Indeterminate or Bogus where it got Secure or Insecure. One verdict changes for a complete answer: that from a wildcard CNAME in an Opt-Out span has no NSEC3 for the closest encloser (RFC 5155 §7.2.6), so a query that is not decided from the CNAME, such as one of type RRSIG, `*` or AXFR, is Indeterminate, as it was with `CutBySigner`; other types are Insecure as before. Tests: `resolver/memory/separate_answers_test.go`, `TestQueryType_WildcardCNAMEUnderOptOut`.

**dnsdata-js, dnsdata-rs:** the same.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.22.0.

---

## UF-033

### dnsdata-js read other texts of a record than Go

**TS source:** `packages/core/src/dnssec/{rrsig,dnskey,ds,nsec,nsec3,dnssec_zone}.ts`, `packages/core/src/verifier/chain.ts::match_ksks_with_anchors`. Go and dnsdata-rs are not affected.

**Problem.** `Buffer.from` skips characters that are not base64 and stops at the first that is not hexadecimal, so the text of a signature, key, digest or salt with such a character was read where Go refuses it. `find_rrsigs` chose the RRSIGs by the first characters of their value, so one with the type covered written `TYPE1` or followed by a tab was not found. `trim()` and `\s` also know other white space than Go. The verdicts differed for records given as text; what was read still had to match the signed data, so nothing forged verified. An NSEC whose type bitmap is empty was not read either, also off the wire, so a denial made with one was Indeterminate where Go has it Secure. RFC 4034 §4.1.2 has no zone publish such an NSEC.

**Fix.** dnsdata-js reads the records of the chain as Go does (`dnssec/presentation.ts`, `dnssec/nsec.ts`), and the digest of a trust anchor. `Result.bogusReason` names a trust anchor whose digest is not read. A type of an NSEC whose name is not read is left out, in all three; an NSEC signed with that type then does not verify, since the bitmap that is checked is the one of the types that were read. Tests: `tests/dnssec/presentation_text.spec.ts`, `tests/dnssec/dnssec_rr.spec.ts`, `tests/verifier/trust_anchor_text.spec.ts`. The other types with base64 or hexadecimal (CERT, OPENPGPKEY, SSHFP, SVCB, TLSA, and the generic form of RFC 3597) are still read as before.

**Tracking:** fixed in dnsdata-js v0.22.0.

---

## UF-034

### White space that RFC 4034 allows was not read

**Source:** Go `verifier/chain.go::matchKSKWithAnchors`, `dnssec/{ds,dnskey,rrsig}.go`; dnsdata-rs the same; dnsdata-js `dnssec/presentation.ts`, `dnssec/rrsig.ts` (records only).

**Problem.** RFC 4034 allows white space within the digest of a DS (§5.3), the key of a DNSKEY (§2.2) and the signature of an RRSIG (§3.2). Go and dnsdata-rs left out a trust anchor with white space in or around its digest, without saying so, and every name was then Bogus (`trust-anchor-mismatch`). dnsdata-js read such an anchor. In records given as text, spaces and tabs were read there, but a line end made the record malformed in all three.

**Fix.** Spaces, tabs, CR and LF are left out of those texts, in records and trust anchors alike, in all three. What is left is read as strictly as before (UF-033), and other characters that Unicode calls white space are refused. The salt and the hash of an NSEC3 may not have white space (RFC 5155 §3.3): there it still ends the field. When no trust anchor matches, `Result.BogusReason` names those whose digest is empty or not hexadecimal. Tests: `dnssec/white_space_test.go`, `verifier/anchor_text_test.go`, with the same cases in every sibling.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.22.0.

---

## UF-035

### Letters outside ASCII were read as ASCII ones

**Source:** Go `dnssec/nsec3.go::base32HexDecode`, `zone/svcb.go::parseSvcParamKey`; dnsdata-js and dnsdata-rs the same; dnsdata-js also `types/dns_type_table.ts::parse_generic_mnemonic`.

**Problem.** The case mapping of Unicode takes some letters outside ASCII to ASCII ones. The hashes of an NSEC3 given as text were read with U+0131 for "I" and U+017F for "S", and in dnsdata-js also with U+00DF for "SS" and ligatures such as U+FB01 for "FI", so that a denial could be Secure there and Indeterminate in Go. The names of SvcParamKeys were read with U+212A for "k", and in Go and dnsdata-rs with U+0130 for "i"; dnsdata-js read `CLASS1` with U+017F for an "S". The signature is checked over the octets that were read, so nothing forged verified, and records read off the wire do not have these letters.

**Fix.** Only the letters of ASCII have two cases there, as in names (RFC 4343). A record with another one is now malformed. Tests: `dnssec/letter_case_test.go`, `zone/svcb_test.go`, with the same cases in every sibling.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.22.0.

---

## UF-036

### Names in RDATA held as octets were signed as received

**Source:** Go `dnssec/zone.go::canonicalBodies`, `verifier/signed.go::signedRData`; dnsdata-js and dnsdata-rs the same.

**Problem.** The canonical form has the names of the types listed in RFC 4034 §6.2 in lowercase. The encoders write them so, but a record of a type without a decoder in `RDataToString` (RP, NAPTR, AFSDB, KX, …) is held in the generic form of RFC 3597, whose octets are written as they are, with the zone handlers registered as well. A signature over such a record with an uppercase letter in a name did not verify, and the answer was Bogus. UF-008 says that RP and NAPTR are lowercased, which held for records given as text only.

**Fix.** `internal/rdata.Canonical` makes the canonical form of octets by type. It is applied where a signature is made or checked, and to `AnswerRecord.RData`, which is what the signature covers. `WireBody` still writes generic RDATA as it is. A name in compressed form is left alone. Shared vectors: `testdata/canonical_rdata.json`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.24.0.

---

## UF-037

### IPv4-mapped addresses in AAAA records

**Source:** Go `wire/rdata.go::decodeAAAA`, `zone/rr.go::writeWireAAAA`; dnsdata-js `zone/dns_zone.ts::parse_ipv6`.

**Problem.** `net.IP.String` writes the address `::ffff:192.0.2.1` as `192.0.2.1`. Go presented an AAAA record so, and did not read that back, nor `::ffff:192.0.2.1`: validating such an answer was an error, where dnsdata-js was Secure. dnsdata-js presented it as `::ffff:c000:201`, but did not read an address that ends in an IPv4 one (RFC 4291 §2.2), and read some malformed addresses that Go refuses: `1::2::3` without its last part, `::` for no group, and a group of five digits.

**Fix.** Both present `::ffff:c000:201`, read every spelling of RFC 4291 §2.2, and refuse an IPv4 address in an AAAA record and the malformed ones. Shared vectors: `testdata/rdata_roundtrip.json` and `testdata/rdata_from_text.json`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.24.0.

---

## UF-038

### Algorithm mnemonics were not read

**Source:** Go `dnssec/{dnskey,rrsig,ds}.go`; dnsdata-js and dnsdata-rs the same.

**Problem.** RFC 4034 §2.2, §3.2 and §5.3 allow the algorithm as a number or as a mnemonic. `257 3 ECDSAP256SHA256 …` was malformed, so the strict reader refused a zone that has it.

**Fix.** The mnemonics of `types.AlgorithmToString` are read, in the case they are written in there. Records are still written with the number. Shared vectors: `testdata/rdata_from_text.json`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.24.0.

---

## UF-039

### A BOM was dropped from TXT strings

**Source:** dnsdata-js `zone/generic.ts::split_character_strings`.

**Problem.** `TextDecoder` drops a BOM unless told not to, so `txt_strings` returned a string without it for a value in generic form, and with it for the same record in presentation form.

**Fix.** The BOM is kept.

**Tracking:** fixed in dnsdata-js v0.24.0; Go not affected.

---

## UF-040

### The JSON of the evidence did not have the same members

**Source:** Go `verifier/result.go::Evidence`; dnsdata-rs `verifier/result.rs`; dnsdata-js `verifier/result.ts`.

**Problem.** A Result without a DS record, such as one for a name in the root zone, had no `evidence.dses` in the JSON of Go and dnsdata-rs, and `"dses": {}` in that of dnsdata-js, whose type has all three members. A consumer written for one could fail on the other.

**Fix.** `dnskeys`, `dses` and `rrsigs` are always there, `{}` without records. The rest of the JSON does not change.

**Tracking:** fixed in Go and dnsdata-rs v0.24.0; dnsdata-js not affected.

---

## UF-041

### A revoked DNSKEY was used

**Source:** Go `dnssec/dnskey.go::signsZoneData`; dnsdata-js `dnssec/sigcheck.ts::signs_zone_data`; dnsdata-rs `dnssec/dnskey.rs`.

**Problem.** RFC 5011 §2.1 forbids the use of a key whose REVOKE flag is set for anything but its own revocation. The flag was not looked at. Following trust anchors as they change (RFC 5011) stays out of scope; this is about the keys of any zone.

**Fix.** Such a key verifies no signature, as one without the Zone Key flag: the reason is `no-matching-key` when no other key signs. A zone in the middle of a revocation, whose DNSKEY RRset both keys sign, stays Secure. The keys are listed in the Result as before.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.24.0.

---

## UF-042

### Signatures were not checked against the time without a usable clock

**Source:** Go `verifier/verifier.go::WithClock`; dnsdata-js `dnssec/dnssec_zone.ts::validity_status`.

**Problem.** `WithClock(nil)` turned the check of the validity period off, and so did, in dnsdata-js, a `now` that returns an invalid `Date`. Neither was documented, and nothing said so.

**Fix.** In Go, nil is the system clock, as `undefined` is in dnsdata-js. In dnsdata-js `validate()` rejects with a `TypeError` when `now` returns an invalid `Date`. `dnssec.Zone.SetClock(nil)` and `set_clock(null)` still mean no check, as documented.

**Tracking:** fixed in Go and dnsdata-js v0.24.0. dnsdata-rs requires a clock, which gives a number, and its browser bindings refuse an invalid `Date`.

---

## UF-043

### A DS RRset from a wildcard needed no proof

**Source:** Go `verifier/chain.go::descendInto`; dnsdata-js `verifier/chain.ts::descend_into`; dnsdata-rs `verifier/chain.rs::descend_into`.

**Problem.** An RRset expanded from a wildcard is authenticated only together with the proof that the next closer name does not exist (RFC 4035 §5.3.3, §5.3.4). Answers and aliases were checked for it (UP-006), the DS RRset of a delegation was not. RFC 4592 §4.6 calls a DS at a wildcard meaningless, so only a zone that has one is concerned.

**Fix.** The DS RRset goes through the same check: Bogus (`wildcard-proof-missing`) without the proof, and Insecure (`opt-out`) when the next closer name is in an Opt-Out span. Tests: `resolver/memory/wildcard_ds_test.go`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.24.0.

---

## UF-044

### Reading a large zone took longer than its length calls for

**Source:** Go `zone/zone.go::ReadString`, `zone/strict.go::strictLogicalLines`; dnsdata-js `zone/dns_zone.ts::read_string`.

**Problem.** Some large zone texts took far more time to read than others of the same length. Only the readers of zone text are concerned, not the answers of a resolver.

**Fix.** The time grows with the length. The records read are the same. Tests: `zone/large_test.go`, dnsdata-js `tests/zone/large.spec.ts`.

**Tracking:** fixed in Go and dnsdata-js v0.24.0; dnsdata-rs not affected.

---

## UF-045

### The deadline of a DoH query in dnsdata-js ended with the response header

**TS source:** `packages/core/src/resolver/doh/client.ts`.

**Problem.** `timeout_ms` and the caller's `AbortSignal` were let go once `fetch` had returned, which it does when the header is there. A provider whose body came late or stopped was waited for without limit, and the next one was not tried (DESIGN.md §4, MUST 6). UF-015 says that dnsdata-js was not affected by the fault recorded there: that is right for the error, and this is another one, of the same client.

**Fix.** Both hold until the body has been read, as in Go and dnsdata-rs. Tests: `tests/resolver/doh/`.

**Tracking:** fixed in dnsdata-js v0.25.0; Go and dnsdata-rs not affected.

---

## UF-046

### The Content-Type of a DoH response was compared as a prefix

**Source:** Go `resolver/doh/client.go`; dnsdata-js `resolver/doh/client.ts`; dnsdata-rs `resolver/message.rs::is_dns_message`, which dnsdata-net and dnsdata-wasm use.

**Problem.** `Application/DNS-Message` was refused, though media types have no regard to case (RFC 9110 §8.3.1), and `application/dns-messagexyz` was accepted.

**Fix.** The type before any parameter is compared as a whole, in any case.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-047

### CR LF line ends in the lenient reader

**Source:** Go `zone/zone.go::ReadString`; dnsdata-js `zone/dns_zone.ts::read_string`; dnsdata-rs `zone/reader.rs::read_string`.

**Problem.** dnsdata-js read no record from a text with CR LF line ends, and did not say so. Go and dnsdata-rs read it and kept the CR at the end of some values. The strict reader was right in all three.

**Fix.** CR LF ends a line, as LF does.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-048

### A line that is no record stopped the lenient reader of dnsdata-js

**TS source:** `packages/core/src/zone/dns_zone.ts::read_string`.

**Problem.** An unknown type, another class or a TTL out of range made `read_string` throw, and the records after that line were not read.

**Fix.** The line is skipped, as in Go and dnsdata-rs. `read_string_strict` is the one that reports it.

**Tracking:** fixed in dnsdata-js v0.25.0; Go and dnsdata-rs not affected.

---

## UF-049

### Numbers out of range were cut to the field

**Source:** Go `zone/rr.go`, `zone/zone.go`; dnsdata-js `zone/dns_zone.ts`; dnsdata-rs `zone/{builtin,reader,text}.rs`.

**Problem.** A preference, port, serial or other number of an MX, SOA, SRV or CAA record above the largest of its field, and a TTL or `$TTL` above it, was taken for that largest value, so a mistake in a zone gave another record without a word. After the last number of a SOA further text was passed over. `NewResourceRecord` took 65537 for type 1.

**Fix.** They are errors: `ReadStringStrict` reports the line, `ReadString` skips a line whose TTL is out of range, and a record with such a value fails when it is encoded. The largest value of each field and the one above it are in `testdata/rdata_from_text.json`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-050

### LOC: forms of a number, and the range of size and precision

**Source:** Go `zone/loc.go`; dnsdata-js `zone/rr/loc_rr.ts`; dnsdata-rs `zone/loc.rs`.

**Problem.** The numbers were read by the number parser of each language, so `nan`, `inf`, an exponent and hexadecimal were taken in some. A number too large for an integer was converted before its range was looked at, which in Go gives another result on amd64 than on arm64. dnsdata-js rounded the half of a negative number the other way, a difference of 1 cm.

**Fix.** Decimal numbers only (RFC 1876 §3); size and precision from 0 to 90,000,000.00 m; the range is checked first; a half is rounded away from zero.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-051

### Empty labels and characters outside ASCII

**Source:** Go `wire/`, `internal/dnsname`, `verifier/verifier.go::Validate`; dnsdata-js `wire/{dns_wire,canonical_name,escape,rdata_decoder}.ts`; dnsdata-rs `wire/`.

**Problem.** `a..b.` became `a.b.`, another name. A character outside ASCII in a name or a CAA tag was one octet here and its UTF-8 form there. A CAA record received with a tag that is not plain text had a value that did not encode to the RDATA it came from.

**Fix.** Both are refused in text. An octet above 0x7f is written as `\DDD` (RFC 1035 §5.1); a name in another script has to be given as its A-label. `Validate` returns `ErrInvalidQName` for a name without a wire form, one of more than 255 octets included, before any query. A CAA record with such a tag is presented in generic form (RFC 3597 §5). dnsdata-rs has two more members of `wire::Error`, `EmptyLabel` and `NotAscii`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-052

### Forms of an address in A records and SVCB hints

**Source:** Go `zone/rr.go`, `zone/svcb.go`; dnsdata-js `wire/ip_parse.ts`; dnsdata-rs `zone/{builtin,svcb}.rs`.

**Problem.** Go and dnsdata-rs took `::ffff:192.0.2.1` for an A record and an `ipv4hint`; dnsdata-js took `192.0.2.01`. The three did not agree on an `ipv6hint` with an IPv4-mapped address either.

**Fix.** An IPv4 address is four decimal numbers without a zero in front (RFC 6943 §3.1.1). An `ipv6hint` takes an IPv6 address that ends in an IPv4 one (`2001:db8::192.0.2.1`), but no IPv4-mapped address, which belongs in an `ipv4hint`.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-053

### A relative name under `$ORIGIN .`

**Source:** Go `zone/zone.go::ReadString`; dnsdata-js `zone/dns_zone.ts::read_string`; dnsdata-rs `zone/reader.rs::read_string`.

**Problem.** `www` under the root became `www..`, a name with an empty label.

**Fix.** `www.`, as in the strict reader.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-054

### Malformed hexadecimal and base64 in dnsdata-js

**TS source:** `packages/core/src/zone/octets.ts` and `zone/rr/{dane,sshfp,cert,openpgpkey,svcb}_rr.ts`.

**Problem.** The digest, key or certificate of a TLSA, SMIMEA, SSHFP, CERT, OPENPGPKEY or SVCB record given as text was read up to the first character that does not belong there, so a shorter one was encoded. UF-033 is the same for the DNSSEC types.

**Fix.** It is an error, as in Go and dnsdata-rs.

**Tracking:** fixed in dnsdata-js v0.25.0; Go and dnsdata-rs not affected.

---

## UF-055

### An IPv6 address in brackets without a port

**Source:** Go `resolver/auth/`, `resolver/dot/` (`NormalizeAddr`); dnsdata-rs `dnsdata-net`.

**Problem.** `[::1]` became `[[::1]]:53`, which no server has.

**Fix.** `[::1]:53`, and port 853 for DoT.

**Tracking:** fixed in Go and dnsdata-rs v0.25.0; dnsdata-js not affected.

---

## UF-056

### A DoH URL outside ASCII in dnsdata-rs

**Source:** dnsdata-rs `dnsdata-net`, the DoH client.

**Problem.** The path of a provider's URL went into the request line as it was given.

**Fix.** A URL with a character outside ASCII is refused; write it as `%XX`.

**Tracking:** fixed in dnsdata-rs v0.25.0; Go and dnsdata-js not affected.

---

## UF-057

### An aborted validation in the browser bindings of dnsdata-rs

**Source:** dnsdata-rs `dnsdata-wasm/src/verifier.rs`.

**Problem.** With a resolver of the caller's own that does not look at the `AbortSignal`, a validation whose signal was aborted went on and returned a Result.

**Fix.** It ends with `VerifierChainTimeoutError`, as in dnsdata-js.

**Tracking:** fixed in dnsdata-rs v0.25.0; Go and dnsdata-js not affected.

---

## UF-058

### The values of SVCB and HTTPS parameters

**Source:** Go `zone/svcb.go`, `wire/rdata_svcb.go`; dnsdata-js `zone/rr/svcb_rr.ts`, `wire/rdata_svcb.ts`, `zone/character_string.ts`; dnsdata-rs `zone/svcb.rs`, `wire/rdata_svcb.rs`.

**Problem.** The value of an SvcParam is a character-string (RFC 9460 §2.1, Appendix A). That of a key written as `keyNNNNN` was read, and presented, as hexadecimal. The escaped comma of a value that is a list (`alpn="a\\,b"`) was not read. In dnsdata-js the names of properties that every object has, such as `constructor`, were taken for the names of keys and of CERT types.

**Fix.** Values are character-strings, quoted or bare, with their escapes; the lists follow Appendix A.1, and an `alpn` id has 1 to 255 octets. A received value is presented the same way, with white space and what cannot be printed as `\DDD`.

**What a user has to change.** A zone with hexadecimal after `keyNNNNN=`. **Such a value is not an error now but another value**: `key667=ab` was the octet 0xab and is the two octets of `ab`. Write `key667=\171` for the former. Names with a value of their own (`alpn`, `port`, `ech`, …) and the validation of received records are not concerned.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-059

### Records without an encoder in the canonical output

**Source:** Go `zone/canonical.go::RecordsCanonical`, `PrintCanonical`; dnsdata-js `zone/dns_zone.ts::records_canonical`; dnsdata-rs `zone/canonical.rs::records_canonical`.

**Problem.** A record of a type without a handler, given as text, has no RDATA octets. The canonical output compared two of them by those octets and left one out as a duplicate (RFC 4034 §6.3).

**Fix.** An error that names the type. Register the handlers of the types, or write the RDATA in generic form (`\#`).

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-060

### The zero value of `SigStatus`

**Source:** Go `dnssec/sigcheck.go`.

**Problem.** `SigVerified` was 0, so a `SigResult` whose status nobody had set read as that of a verified signature. Nothing in this module did so.

**Fix.** `SigInvalid` is 0 and `SigVerified` the last. Code that uses the names need only be compiled again; code that keeps the numbers has to change them. The strings, which the JSON of a Result has, are as before.

**Tracking:** fixed in Go v0.25.0; dnsdata-js uses strings, and dnsdata-rs an enum without a default.

---

## UF-061

### Unknown types in the type list of a record

**Source:** Go `zone/strict.go`; dnsdata-js `zone/strict.ts`; dnsdata-rs `zone/strict.rs`.

**Problem.** A mnemonic that is not known in the type list of an NSEC, NSEC3 or CSYNC record was left out of the record, also by the strict reader, which is to report what it cannot read. dnsdata-js was right for CSYNC.

**Fix.** The strict reader refuses it. `TYPEnnnnn` (RFC 3597) is read as before.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-062

### Directives and type arguments outside ASCII

**Source:** Go `zone/strict.go`, `cmd/dnsview`; dnsdata-js `zone/strict.ts`, `cli/{dnsview,main}.ts`; dnsdata-rs `zone/strict.rs`, `dnsview`.

**Problem.** As in UF-035: a letter whose other case is an ASCII letter was read as that letter, in `$ORIGIN` and in the type given to a command.

**Fix.** Only ASCII letters are compared without regard to case.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-063

### The class of the error for a value that cannot be encoded, in dnsdata-js

**TS source:** `packages/core/src/zone/dns_zone.ts::get_wire_body`.

**Problem.** `get_wire_body`, and the `cause` of a `DNSZoneParseError`, had the class of an error of the presentation format, where Go has `ErrRDataFormat` and dnsdata-rs its counterpart.

**Fix.** `DNSZoneRDataFormatError`, for a malformed name in the RDATA too, which was a `DNSWireError`. A handler built directly and `get_handler` throw what they did, as `ParseDNSKey` does in Go. `DNSZoneParseError` and `DNSZoneException`, the base class, are unchanged.

**Tracking:** fixed in dnsdata-js v0.25.0; Go and dnsdata-rs not affected.

---

## UF-064

### The Result of dnsdata-js was not written as that of Go

**TS source:** `packages/core/src/verifier/{result,chain,reason}.ts`.

**Problem.** `JSON.stringify` of a Result had the same members and values in another order, and five texts of `bogusReason` were worded differently, the one for a verifier without trust anchors among them.

**Fix.** The order and the texts are those of Go. `tests/verifier/go_parity.spec.ts` compares 147 Results with the text of Go byte for byte. To tell the reasons apart use `reasonCode`, not the text.

**Tracking:** fixed in dnsdata-js v0.25.0; Go and dnsdata-rs not affected.

---

## UF-065

### The built-in trust anchors of dnsdata-js were shared

**TS source:** `packages/core/src/dnssec/root_anchors.ts`.

**Problem.** `BUILTIN_ROOT_ANCHORS` was the object that every verifier without anchors of its own used, so a program that changed it changed them for all.

**Fix.** `builtinRootAnchors()` returns a new copy, which `Verifier` and `loadRootAnchors` use. A change to `BUILTIN_ROOT_ANCHORS` has no effect on a verifier any more.

**Tracking:** fixed in dnsdata-js v0.25.0; Go and dnsdata-rs not affected.

---

## UF-066

### Trust anchor files were read leniently by dnsdata-js

**TS source:** `packages/core/src/dnssec/root_anchors.ts::parseRootAnchors`.

**Problem.** A member that the format does not have, such as a misspelt one, and a value of another type or out of range were passed over.

**Fix.** They are errors, as in Go and dnsdata-rs.

**Tracking:** fixed in dnsdata-js v0.25.0; Go and dnsdata-rs not affected.

---

## UF-067

### Flags of `dnsview` in dnsdata-js

**TS source:** `packages/core/src/cli/dnsview.ts`.

**Problem.** `-cd=1` and `-timeout .5s` were refused.

**Fix.** The spellings of a boolean and of a duration are those of Go's `flag` package.

**Tracking:** fixed in dnsdata-js v0.25.0; Go and dnsdata-rs not affected.

---

## UF-068

### `Zone.print(0)` in dnsdata-js

**TS source:** `packages/core/src/zone/dns_zone.ts::print`.

**Problem.** Type 0 stands for every type in `Zone.Print` of Go, in dnsdata-rs and in `print_canonical` of dnsdata-js. `print(0)` looked for records of type 0 and printed nothing.

**Fix.** It prints every type.

**Tracking:** fixed in dnsdata-js v0.25.0; Go and dnsdata-rs not affected.

---

## UF-069

### The class of the records

**Source:** Go `verifier/chain.go`, `dnssec/zone.go::FindRRSIGs`; dnsdata-js `verifier/chain.ts`, `dnssec/dnssec_zone.ts::find_rrsigs`; dnsdata-rs `verifier/chain.rs`, `dnssec/zone.rs::find_rrsigs`.

**Problem.** An RRset has one class (RFC 2181 §5), and an RRSIG has that of the RRset it covers (RFC 4034 §3). The verifier asks for class IN and took records of any class from the answer.

**Fix.** The verifier leaves out what is not of class IN before anything else looks at an answer, and `FindRRSIGs` returns the RRSIGs of the class of the RRset. A resolver of the caller's own has to set the class of its records (1): with none set, the verifier now sees no records.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0. Shared answers: `testdata/verifier_answers.json`, which has the whole answers of a resolution and the outcome each has to have, here and for the five below.

---

## UF-070

### The validity period and the year 2106

**Source:** Go `dnssec/sigcheck.go`, `verifier/signed.go`; dnsdata-js `dnssec/clock.ts`, `verifier/signed.ts`; dnsdata-rs `dnssec/sigcheck.rs`, `verifier/signed.rs`.

**Problem.** Inception and expiration are seconds since 1970 in 32 bits, and are compared as serial numbers (RFC 4034 §3.1.5, RFC 1982). They were compared as plain numbers, so a signature whose period includes the end of the 32 bits, on 7 February 2106, would not verify.

**Fix.** The difference to the clock is taken in 32 bits. It also follows that a time more than 2^31 seconds (68 years) away is on the other side: a signature that expires later than that from now is `sig-expired`, where it verified before.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-071

### The TTL of a validated answer

**Source:** Go `verifier/signed.go::signedTTL`; dnsdata-js `verifier/signed.ts`; dnsdata-rs `verifier/signed.rs::signed_ttl`.

**Problem.** RFC 4035 §5.3.3 limits it to the least of the TTL of the RRset, that of the RRSIG, the original TTL and the time until the signature expires. The second was left out.

**Fix.** It is one of them. With several signatures the one that can be used longest decides, as before. `ttl` in `answer` and `aliases`, and `negativeTtl`, can be smaller.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-072

### Malformed NSEC3 records, and a CNAME at a delegation

**Source:** Go `verifier/negative.go`, `dnssec/{nsec,nsec3}.go::ProvesNoDS`; dnsdata-js `verifier/negative.ts`, `dnssec/{nsec,nsec3}.ts`; dnsdata-rs `verifier/negative.rs`, `dnssec/{nsec,nsec3}.rs`.

**Problem.** Only a zone that signs such records is concerned. An NSEC3 took part in a proof with an owner that is not one label below the apex, and with an owner hash or next hash of another length than SHA-1 has (RFC 5155 §3). At the apex, NS without SOA did not rule a closest encloser out (§8.3). An NSEC or NSEC3 with NS and CNAME proved that a delegation has no DS (§8.6).

**Fix.** The records are not used. `ProvesNoDS` is `false` when CNAME is listed. The `nsec3_candidates` of dnsdata-js has a second argument, the name of the zone, that can be left out.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-073

### Denials that depended on the order of the records

**Source:** Go `verifier/negative.go`, `verifier/leaf_negative.go`; dnsdata-js `verifier/{negative,leaf_negative}.ts`; dnsdata-rs `verifier/{negative,leaf_negative}.rs`.

**Problem.** A zone that is signed as it should be has one NSEC or NSEC3 for a name, and its records agree. Where they do not, the first that fits decided, in the order of the answer, or in Go in the order of a map, so that two runs could differ.

**Fix.** They are tried by owner name and RDATA, in canonical order. A name is a closest encloser only when no NSEC3 of it that verifies says otherwise.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-074

### The bits of NSEC and RRSIG in an NSEC

**Source:** Go `dnssec/nsec.go::ProvesNoData`; dnsdata-js `dnssec/nsec.ts`; dnsdata-rs `dnssec/nsec.rs`.

**Problem.** A name with an NSEC has an NSEC and an RRSIG, whatever its bitmap says, and RFC 4035 §5.4 has the two bits ignored. An NSEC without them, which only a faulty signer makes, was taken for a proof that there is no NSEC or RRSIG.

**Fix.** `ProvesNoData` of an NSEC is `false` for both types. For an NSEC3 it is as before: it does not list NSEC, which a zone with NSEC3 does not have.

**Tracking:** fixed in Go, dnsdata-js and dnsdata-rs v0.25.0.

---

## UF-075

### Values that dnsdata-js reads and writes otherwise

**TS source:** `packages/core/src/zone/character_string.ts`, `zone/dns_zone.ts`, `zone/rr/{dane,eui,hinfo,naptr,sshfp}_rr.ts`.

**Problem.** dnsdata-js was not compared with the values that Go makes, as dnsdata-rs is. It wrote RDATA that does not decode for a HINFO or NAPTR record with a character-string of more than 255 octets, and an empty RDATA for an NS, CNAME, PTR or DNAME record without a name. It read an octet of an EUI48 or EUI64 record that is not two digits (RFC 7043), an SSHFP, TLSA or SMIMEA record without data, and a line end between the strings of a NAPTR record. It refused white space in front of the value of an SSHFP, TLSA or SMIMEA record, and one in parentheses over several lines in a file with CR LF. An unknown type in a CSYNC or RRSIG value was an `UnknownRRTypeError`.

**Fix.** As in Go. The tests of dnsdata-js compare its values with those of Go, from the same files as the tests of dnsdata-rs. The validation of received answers is not concerned.

**Tracking:** fixed in dnsdata-js v0.25.1; Go and dnsdata-rs not affected.

---

## UF-076

### Unknown types in a CSYNC record

**Source:** Go `zone/csync.go::ParseCSYNC`; dnsdata-rs `zone/csync.rs`.

**Problem.** UF-061 made the strict reader refuse a type that is not known in a type list. The lenient reader, and a CSYNC record made from text, still left it out: `1 0 A NOSUCH` was written as a record for A only, and `1 0 a ns` as one for no type at all. A type that is not known is written `TYPEnnnnn` (RFC 7477 §2.1.2, RFC 3597 §5). dnsdata-js was right.

**Fix.** `ParseCSYNC` returns `ErrPresentationFormat`, and `WireBody` of the record `ErrRDataFormat`; dnsdata-rs has their counterparts. A zone with such a record is not signed and has no canonical form, as in dnsdata-js. This holds for a type that has a mnemonic at IANA but none here, such as `KX`, too: it is written `TYPE36`. The type lists of NSEC and NSEC3 are as they were in all three.

**Tracking:** fixed in Go and dnsdata-rs v0.25.1; dnsdata-js not affected.

---

## UF-077

### NAPTR records over several lines, with CR LF

**Source:** Go `zone/naptr.go`; dnsdata-rs `zone/naptr.rs`.

**Problem.** In parentheses a line end is white space (RFC 1035 §5.1). In a file with CR LF the CR stayed between the strings of a NAPTR record, where only a space and a tab were skipped, and the strict reader refused the record. dnsdata-js was right.

**Fix.** The CR is skipped as well. A line end outside parentheses still ends the record.

**Tracking:** fixed in Go and dnsdata-rs v0.25.1; dnsdata-js not affected.

---

## UP-001

### DNSSEC chain validator with pluggable Resolver

**Go source:** `verifier/` (`doc.go`, `verdict.go`, `result.go`, `resolver.go`,
`verifier.go`, `chain.go`, `errors.go`).

**What it adds.** A self-contained chain-of-trust walker that takes a
`(qname, qtype)` pair and produces a four-state `Verdict`
(`Secure | Insecure | Bogus | Indeterminate`) along with the raw evidence
(DS / DNSKEY / RRSIG presentation values) consumed during validation.

**Public API surface.**

```go
type Verifier struct{ /* opaque */ }

func NewVerifier(opts ...Option) (*Verifier, error)
func (v *Verifier) Validate(ctx context.Context, qname string, qtype uint16) (*Result, error)

type Option func(*Verifier)
func WithResolver(Resolver) Option              // required
func WithTrustAnchors(*dnssec.RootAnchors) Option
func WithClock(func() time.Time) Option

type Resolver interface {
    Query(ctx context.Context, name string, qtype uint16) ([]*zone.ResourceRecord, error)
}

type Verdict uint8
const (
    VerdictIndeterminate Verdict = iota
    VerdictSecure
    VerdictInsecure
    VerdictBogus
)

type Result struct {
    Verdict     Verdict
    Chain       []ZoneStep
    InsecureAt  string
    BogusAt     string
    BogusReason string
    Evidence    Evidence
}
```

**Design decisions worth carrying back to TS.**

1. **Resolver is an interface, not a concrete DoH client.** The walker is
   transport-agnostic; backends include DoH, authoritative UDP/TCP, and
   in-memory test fixtures. In TS the equivalent is an `interface Resolver`
   accepting `(name, qtype) → Promise<ResourceRecord[]>`.
2. **Four-state verdict with explicit Indeterminate.** RFC 4033 §5 names all
   four; mailsec-probe expects them as the lower-case strings
   `"secure"|"insecure"|"bogus"|"indeterminate"` (Result MarshalJSON enforces
   this).
3. **Trust anchors are caller-supplied, defaulting to the embedded built-in
   set.** No filesystem reads from the package itself — the caller opens any
   `~/.dnsdata/root-anchors.json` and hands it to `ReadAnchors` / passes the
   resulting `*RootAnchors` to `WithTrustAnchors`. Mirrors DESIGN.md MUST NOT
   23 ("no implicit filesystem writes / reads").
4. **`context.Context` propagates cancel / deadline** through every Resolver
   call. The TS port should use `AbortSignal` similarly so a single cancel
   tears down the whole chain walk.
5. **No init() side effects.** `NewVerifier` explicitly calls
   `dnssec.RegisterHandlers()` as part of construction, instead of relying on
   import-time registration. In TS, an equivalent `register_handlers()` call
   should land in the constructor (or be documented as a one-time bootstrap).
6. **Handler registration is global / package-level.** Multiple Verifiers can
   coexist because handler registration is idempotent and read-only after
   first call; per-Verifier registries are deferred (DESIGN.md §4 SHOULD #16
   captures this as a future optimisation).
7. **Evidence is presentation-form text, not parsed handlers.** Result is
   JSON-serialisable out of the box (DESIGN.md MUST 10) without writing
   custom marshallers for each handler type. TS can mirror this by storing
   strings rather than DNSKey / RRSig instances.
8. **Walker scope (v0.1.0).** Positive validation only. The following are
   deliberately deferred and tracked in `doc.go`:
   - NSEC / NSEC3 negative proofs (Insecure vs Bogus distinction at no-DS).
   - CNAME / DNAME chasing.
   - RFC 5011 trust-anchor rollover.
   - DNSKEY / DS rrset caching across calls (DESIGN.md SHOULD #13).
9. **Descent must continue past empty non-terminals.** The descent
   loop walks `descendantZones(qname)` (e.g.
   `["jp.", "ad.jp.", "wide.ad.jp."]` for `wide.ad.jp.`). When a
   parent returns no DS records for a child label AND no NSEC/NSEC3
   proof of no-DS, the child is not a zone cut and the loop MUST keep
   iterating to the next deeper descendant — it MUST NOT bail out to
   leaf resolution, because a deeper label may still be a real cut.
   See **post-fix gotcha** below: the Go implementation initially
   short-circuited here, which misclassified every `*.ad.jp` / `*.co.jp`
   / `*.ne.jp` name as Bogus. Fixed in dnsdata-go
   [#1](https://github.com/shigeya/dnsdata-go/issues/1). TS port-back
   must arrive with the same behaviour from day one; add chain-walk
   tests for at least one multi-label TLD case (e.g. signed
   `wide.ad.jp.` under empty-non-terminal `ad.jp.`).

**TS migration notes.**

- `context.Context` ↔ `AbortSignal`. `ctx.Err()` checks become
  `signal.aborted` checks at the same yield points.
- Crypto: Node's `crypto.verify(null, msg, pub, sig)` already covers Ed25519
  and ECDSA; the RSA path needs `RSA-` prefixed hash strings (already used in
  `dnssec_rr.ts`).
- Test fixtures: the Go side builds three signed `dnssec.Zone` instances in
  memory and threads them through a mock Resolver. TS can do the same once
  `dnssec_zone.ts`'s `sign_rr` method gains a Resolver-shaped consumer.

**Status.** Ships in dnsdata-go v0.1.0 (Week 3). Landed in dnsdata-js
[#17](https://github.com/shigeya/dnsdata-js/pull/17) as
`packages/core/src/lib/verifier.ts` + `tests/lib/verifier.spec.ts`.

**Tracking:** landed-upstream — issue [shigeya/dnsdata-js#5](https://github.com/shigeya/dnsdata-js/issues/5), PR [#17](https://github.com/shigeya/dnsdata-js/pull/17).

---

## UP-002

### DNS message wire-format parser + RDATA presentation decoders

**Go source:** `wire/name_decompress.go`, `wire/message.go`, `wire/rdata.go`.
Tests: `wire/name_decompress_test.go`, `wire/message_test.go`,
`wire/rdata_coverage_test.go`.

**What it adds.** A low-level decoder that turns DNS response bytes into a
structured [RawMessage] (header + question + answer/authority/additional
sections of RawRR), plus an `RDataToString` that converts the wire-form RDATA
of any of the common types back into the same presentation text that
`zone.NewResourceRecord` and the DNSSEC handlers consume. Together they
unblock real-network use of the chain validator (UP-001): the DoH client's
new `Client.Resolve` method composes ParseMessage + RDataToString to produce
`[]*zone.ResourceRecord` directly.

**Public API surface.**

```go
// Names with compression pointers (RFC 1035 §4.1.4).
func ParseDomainName(msg []byte, offset int) (string, int, error)

// Header + Question + RawRR per section.
type Header struct {
    ID, Flags, QDCount, ANCount, NSCount, ARCount uint16
}
func (h Header) QR() bool
func (h Header) AA() bool
func (h Header) TC() bool
func (h Header) RD() bool
func (h Header) RA() bool
func (h Header) AD() bool
func (h Header) CD() bool
func (h Header) RCode() uint8

type Question struct{ Name string; Type, Class uint16 }
type RawRR struct{ Name string; Type, Class uint16; TTL uint32; RData []byte; RDataStart int }
type RawMessage struct{ Raw []byte; Header Header; Question Question; Answer, Authority, Additional []RawRR }

func ParseMessage(msg []byte) (*RawMessage, error)

// Per-type RDATA decoder. Unknown types render in RFC 3597 §5 form.
func RDataToString(msg []byte, rrtype uint16, rdata []byte, rdataStart int) (string, error)
```

Types handled by `RDataToString`: A, AAAA, NS, CNAME, PTR, DNAME, MX, TXT,
SOA, SRV, CAA, DNSKEY, CDNSKEY, DS, CDS, RRSIG, NSEC, NSEC3, NSEC3PARAM.

**Design decisions worth carrying back to TS.**

1. **Decoder lives in `wire/`, with no dependency on `zone` / `dnssec`.**
   This keeps the package graph acyclic: wire is the lowest layer, zone and
   dnssec sit above it, and any "parse message → ResourceRecord" adapter
   lives in a caller package (in Go: `resolver/doh.Client.Resolve`). In TS
   the equivalent is to put the decoder in `dns_wire.ts` siblings rather
   than inside `dns_zone.ts`.
2. **Presentation text is the bridge.** RDATA decoders emit the same text
   the zone-file format would use. That keeps the parser independent of the
   handler registry: callers can re-parse with their existing
   `ResourceRecord` machinery. The alternative (parser-knows-handlers)
   couples wire to dnssec.
3. **Names embedded in RDATA can be compressed.** `RDataToString` takes the
   full message bytes plus `rdataStart` precisely so MX exchange, SOA
   mname / rname, NS, RRSIG signer, and friends can follow pointers that
   point outside the RDATA region. In TS the equivalent constraint is to
   pass the whole `Uint8Array` and the absolute offset to the field decoder.
4. **Compression-pointer safety in `ParseDomainName`.** Pointers must
   strictly point earlier in the message (RFC 1035 §4.1.4), label-length
   bytes ≥ 64 are rejected (the reserved 0x40 / 0x80 prefixes), and a hop
   cap aborts pathological inputs. Hops are also tracked through a `visited`
   set as belt-and-braces.
5. **Unknown types use RFC 3597 §5 generic form.** `\# <rdlen> <hex>`.
   Lets the decoder degrade safely for types the table doesn't know.
6. **`RDataStart` on every `RawRR`.** Carrying the offset on the struct (in
   addition to the byte slice) means callers don't need slice arithmetic to
   recover where the RDATA lives. In TS the same role can be filled by an
   `rdataOffset: number` field on the parsed RR.
7. **`Client.Resolve` glue.** The DoH client gains a `Resolve(ctx, name,
   qtype) → ([]*zone.ResourceRecord, error)` method that wraps `Query +
   ParseMessage + RDataToString + zone.NewResourceRecord`. The Go
   verifier.Resolver interface is satisfied via
   `verifier.ResolverFunc(client.Resolve)` — no separate adapter type
   needed.

**TS migration notes.**

- `Uint8Array` slices are reference views over an `ArrayBuffer`; record both
  the slice and its offset explicitly (TS has no `unsafe.Pointer` to recover
  it). The `RawRR` shape with `rdataOffset` is a natural fit.
- Base32hex encode is included locally in `wire/rdata.go` because importing
  `dnssec` from wire would cycle. TS does not have the same cycle constraint
  (modules can be more freely organised), but factoring base32hex into its
  own utility avoids re-implementing it in multiple places.
- Decompression: the pointer chase is iterative with cycle detection. A
  recursive implementation in TS would also need the same hop cap; pick 32
  to match.

**Status.** Ships in dnsdata-go v0.1.0 (Week 3). Landed in dnsdata-js
[#19](https://github.com/shigeya/dnsdata-js/pull/19) as
`packages/core/src/lib/dns_message.ts` +
`packages/core/src/lib/rdata_decoder.ts` (with paired spec files).

**Tracking:** landed-upstream — issue [shigeya/dnsdata-js#6](https://github.com/shigeya/dnsdata-js/issues/6), PR [#19](https://github.com/shigeya/dnsdata-js/pull/19).

---

## UP-003

### UDP / TCP authoritative-DNS client

**Go source:** `resolver/auth/` (`doc.go`, `errors.go`, `client.go`,
`resolve.go`). Tests in `client_test.go`. Builds on `wire.BuildQuery` /
`wire.ParseMessage` / `wire.RDataToString` shared with `resolver/doh`.

**What it adds.** A plain-DNS (RFC 1035) client for use against
authoritative name servers, recursive resolvers, or a local stub.
Mirrors `resolver/doh` in shape (Client + Options + Resolve method
satisfying `verifier.Resolver`), differing only in transport.

**Public API surface.**

```go
type Client struct{ /* opaque */ }

func NewClient(opts ...Option) *Client
func (c *Client) Query(ctx context.Context, qname string, qtype uint16) ([]byte, error)
func (c *Client) QueryRaw(ctx context.Context, queryID uint16, query []byte) ([]byte, error)
func (c *Client) Resolve(ctx context.Context, name string, qtype uint16) ([]*zone.ResourceRecord, error)
func (c *Client) Servers() []string

type Option func(*Client)
func WithServers(addrs ...string) Option
func WithTimeout(d time.Duration) Option
func WithUDPBufferSize(n int) Option
func WithDialer(d net.Dialer) Option

func NormalizeAddr(addr string) string
```

**Design decisions worth carrying back to TS.**

1. **UDP first, TCP on truncation.** When the UDP response has the TC
   flag set (RFC 1035 §4.2.1) the client replays the same query over
   TCP transparently. The 2-byte big-endian length prefix on the wire
   (RFC 1035 §4.2.2) is handled here. TS does this via the `dgram`
   and `net` modules; the framing logic ports straight across.
2. **Caller supplies the server list — no `/etc/resolv.conf` reads.**
   `auth.WithServers("1.1.1.1:53", "8.8.8.8:53")` is the only way to
   point the client. `NormalizeAddr` appends the default :53 port
   when missing. Per DESIGN.md MUST 9 this is a hard requirement so
   mailsec-probe's `--dns-server <ip>` round-trips cleanly without
   accidental fall-back to the system resolver.
3. **Shared query builder.** `wire.BuildQuery` / `BuildQueryWithID`
   construct the EDNS(0) / DO-bit query message; both `doh.Client`
   and `auth.Client` call it. In TS the equivalent factoring is to
   keep the query builder in `dns_wire.ts` next to the wire codec.
4. **Per-server fail-over with `errors.Join`.** Same approach as DoH:
   `ErrAllServersFailed` is joined with the first inner error so
   `errors.Is` against the inner sentinel still resolves.
5. **Transaction-ID validation.** The response's ID is compared with
   the query's; mismatches return `ErrIDMismatch`. This is a thin
   safety net against trivial off-path responses on shared UDP
   sockets — useful when the caller passes the same `Client` to
   multiple goroutines (each goroutine still gets its own random ID
   via `RandomQueryID`).
6. **`Dialer` injection for tests.** `WithDialer` lets tests swap in
   a controlled `net.Dialer`; the production default uses
   `net.Dialer{}`. TS can structure the same way with a small
   `Dialer` interface and a default implementation backed by the
   stdlib `dgram` / `net` modules.
7. **Method value satisfies `verifier.Resolver`.** Just like the DoH
   adapter, the wiring is `verifier.ResolverFunc(c.Resolve)`. No
   shim package is needed.
8. **Per-server timeout vs per-call deadline.** `WithTimeout` is the
   per-server budget; the caller's `context.Deadline` shrinks the
   effective budget if it's tighter. This keeps the failover loop
   responsive without forcing every caller to set a context deadline.

**TS migration notes.**

- Node's `dgram.createSocket('udp4')` and `net.createConnection()` map
  to the Go `net.Dialer.DialContext("udp" / "tcp", addr)` calls.
- TCP length-prefix framing is identical (2-byte big-endian); reuse
  the same `Buffer` slice arithmetic that DoH callers already use.
- `AbortSignal` propagates the cancel just like `ctx` does in Go;
  hook it into `socket.close()` on UDP and `connection.destroy()` on
  TCP for the deadline path.

**Status.** Ships in dnsdata-go v0.1.0 (Week 3). Landed in dnsdata-js
[#21](https://github.com/shigeya/dnsdata-js/pull/21) as
`packages/core/src/lib/resolver_auth.ts` (with paired spec file).

**Tracking:** landed-upstream — issue [shigeya/dnsdata-js#7](https://github.com/shigeya/dnsdata-js/issues/7), PR [#21](https://github.com/shigeya/dnsdata-js/pull/21).

---

## UP-004

NSEC / NSEC3 negative-proof primitives, plus the verifier-side wiring
that lifts no-DS-at-delegation, NODATA-at-leaf, and NXDOMAIN-at-leaf
responses from "no rrset present" silence into concrete verdicts with
labelled reasons. Includes a six-state Verdict enum so the two
secure-negative outcomes are distinguishable from "couldn't classify".

**Go source.** `dnssec/canon.go`, `dnssec/nsec.go` (CoversName /
MatchesName / ProvesNoData / ProvesNoDS), `dnssec/nsec3.go`
(CoversHash / HasOptOut / ProvesNoData / ProvesNoDS /
OwnerHashFromName), `verifier/negative.go`,
`verifier/leaf_negative.go`, `verifier/chain.go::descendInto` and
leaf step, `verifier/verdict.go`, `verifier/result.go::InsecureReason`
and `NegativeReason`.

**Public API.**

```go
// dnssec/canon.go
func CompareCanonicalNames(a, b string) int    // RFC 4034 §6.1
func EqualCanonicalNames(a, b string) bool

// dnssec/nsec.go
func (n *NSEC) MatchesName(owner, qname string) bool
func (n *NSEC) CoversName(owner, qname string) bool      // strict (open) range
func (n *NSEC) ProvesNoData(qtype uint16) bool           // !qtype && !CNAME
func (n *NSEC) ProvesNoDS() bool                          // NS && !DS && !SOA

// dnssec/nsec3.go
func (n *NSEC3) HasOptOut() bool
func (n *NSEC3) CoversHash(ownerHash, target []byte) bool
func (n *NSEC3) ProvesNoData(qtype uint16) bool
func (n *NSEC3) ProvesNoDS() bool
func OwnerHashFromName(owner string) ([]byte, error)

// verifier/verdict.go
const (
    VerdictIndeterminate Verdict = iota
    VerdictSecure
    VerdictSecureNoData      // new in v0.2.0
    VerdictSecureNXDomain    // new in v0.2.0
    VerdictInsecure
    VerdictBogus
)

// verifier/result.go
type Result struct {
    // ... existing fields ...
    InsecureReason string `json:"insecureReason,omitempty"`
    NegativeReason string `json:"negativeReason,omitempty"`
}
```

**Design decisions.**

1. **Primitive split, not a single big proof function.** The dnssec
   package exports only the small "does this NSEC/NSEC3 cover / match /
   look like no-DS" questions. The verifier composes them into a proof
   in `verifier/negative.go::proveNoDS`. This keeps `dnssec/` free of
   any chain-walker semantics, and lets future no-DATA / NXDOMAIN
   proof helpers reuse the same primitives.
2. **Canonical order treats trailing dot as decoration.** RFC 4034
   §6.1 leaves the choice of FQDN representation to implementations.
   We strip a trailing `.` before splitting on `.`, so `"com"` and
   `"com."` compare equal and the root sorts strictly lowest.
3. **Wrap-around NSEC / NSEC3.** Both `NSEC.CoversName` and
   `NSEC3.CoversHash` recognise the zone-trailing record (where
   next <= owner) and accept "either greater than owner OR less than
   next" as a valid cover. Tests pin this behaviour against both the
   normal and wrap cases.
4. **Bitmap "no-DS shape" requires NS and forbids both DS and SOA.**
   Forbidding SOA distinguishes a delegation point from a zone apex
   NSEC. Forbidding DS is the literal proof statement. Requiring NS
   guards against accidentally accepting an NSEC at a name the parent
   never delegated.
5. **Opt-out NSEC3 is honoured.** `proveNoDSWithNSEC3` first searches
   for a matching NSEC3 (owner-hash == H(childName)); if none, it
   re-walks looking for an NSEC3 that has the opt-out flag *and*
   covers H(childName). This makes proof discovery cheap in the
   common case while still supporting RFC 5155 §6 opt-out chains.
6. **Each candidate proof is signature-verified.** A bogus parent
   could otherwise insert an unsigned NSEC and lie about the bitmap.
   `parent.VerifyRRSet(owner, NSEC|NSEC3, KeyModeNone, "")` runs once
   per accepted candidate; if it fails the candidate is skipped, not
   reported as an error, so the chain walker falls through to its
   pre-existing "no proof" behaviour.
7. **`proveNoDS` returns (bool, string), never an error.** A failed
   proof is a classification outcome, not a runtime failure: the
   verifier's job is to *try* to prove no-DS and quietly give up if
   it can't. The string carries the proof source for `InsecureReason`.
8. **Chain walker stays backwards-compatible.** When proof is absent,
   `descendInto` keeps returning `descendNoCut` — so existing callers
   that ask for DS at a name that isn't a zone cut (most importantly
   qname itself in `Validate`) still proceed correctly to the leaf
   resolution step.
9. **Leaf step distinguishes secure-negative from indeterminate.**
   When the leaf rrset is empty, `Validate` tries `proveNoData` first
   (matching NSEC/NSEC3 with qtype missing from the bitmap), then
   `proveNXDomain`. A successful proof produces a real positive
   classification — `VerdictSecureNoData` or `VerdictSecureNXDomain`
   — instead of conflating it with "we couldn't tell".
10. **NSEC3 NXDOMAIN does the full three-record proof.** RFC 5155 §8.4
    requires a closest-encloser match, a next-closer cover, and a
    wildcard cover. The implementation walks qname's ancestors from
    longest to shortest to find the CE, then re-uses
    `findCoveringNSEC3` for NC and the wildcard. Skipping any of the
    three short-circuits to "no proof".
11. **NXDOMAIN proofs require wildcard non-existence.** Without it, a
    zone with a wildcard could lie by suppressing the wildcard answer
    and serving NSECs that only cover qname. NSEC NXDOMAIN therefore
    needs both a qname-covering NSEC and an NSEC denying
    `*.<closest-encloser>`.
12. **Six-state Verdict is additive, not breaking.** The original four
    strings (`secure`, `insecure`, `bogus`, `indeterminate`) keep their
    exact spelling. The new states use dash-separated names so old
    consumers either route them through their default case or upgrade
    to switch on the new strings explicitly.

**TS migration notes.**

- TS already has `NSEC` and `NSEC3` types in `dnssec_rr.ts` with
  `covers_type` predicates. The new methods translate cleanly into
  member functions; canonical-name compare belongs in
  `dnssec_util.ts` or alongside the bitmap helpers.
- TS lacks a chain validator today (UP-001), so `proveNoDS` will land
  there at the same time. Until then the dnssec/ primitives can ship
  independently and be unit-tested with the same fixtures.
- Base32hex decoding already exists for the NSEC3 next-hashed-owner
  field; `ownerHashFromName` reuses the same routine on the leftmost
  label.
- `bytes.Compare` on hashes maps to a `Uint8Array` byte-wise compare
  loop in TS (no built-in lexicographic comparator for typed arrays).
- The six-state Verdict can be encoded in TS as a string literal
  union: `"secure" | "secure-nodata" | "secure-nxdomain" | "insecure"
  | "bogus" | "indeterminate"`. Keep the spellings to preserve the
  JSON contract.
- The closest-encloser walk (ancestors from longest to shortest,
  hashing each) is straightforward in TS once `ComputeNSEC3Hash` is
  ported. Wildcard prefixing is plain string concatenation.

**Status.** Ships in dnsdata-go v0.2.0 (Week 4). Landed in dnsdata-js
[#22](https://github.com/shigeya/dnsdata-js/pull/22) — the canonical-name
helpers ship as `packages/core/src/lib/dnssec_util.ts`; the NSEC /
NSEC3 primitives extend the existing `dnssec_rr.ts` types. Coverage in
`tests/lib/dnssec_negative.spec.ts` + `tests/lib/dnssec_util.spec.ts`.

**Tracking:** landed-upstream — issue [shigeya/dnsdata-js#8](https://github.com/shigeya/dnsdata-js/issues/8), PR [#22](https://github.com/shigeya/dnsdata-js/pull/22).

---

## UP-005

CNAME and DNAME chasing in the chain validator, plus the
verdict-combination policy that lets multi-hop chains produce a
single coherent answer.

**Go source.** `verifier/alias.go` (`tryCNAME`, `tryDNAME`,
`synthesiseDNAMETarget`), `verifier/chain.go::Validate` and
`validateOneHop` / `resolveLeaf` factoring,
`verifier/result.go::AliasStep`, `verifier/chain.go::combineVerdicts`,
`verifier/chain.go::MaxAliasHops`.

**Public API.**

```go
// verifier
const MaxAliasHops = 10

type AliasStep struct {
    Type    string  `json:"type"`     // "cname" | "dname"
    From    string  `json:"from"`
    Target  string  `json:"target"`
    Zone    string  `json:"zone"`
    Verdict Verdict `json:"verdict"`
}

type Result struct {
    // ... existing fields ...
    Aliases []AliasStep `json:"aliases,omitempty"`
}
```

**Design decisions.**

1. **Outer loop over single-hop chain walks.** `Validate` calls
   `validateOneHop` per redirection, restarting from the root every
   time. This is wasteful (root, TLD, and often the parent zone are
   re-walked) but simple, and the `Result.Chain` field is
   deduplicated by zone name so the audit trail does not balloon. A
   future cache hook (DESIGN.md SHOULD #13) will eliminate the cost.
2. **Worst-of verdict combination.**
   `Bogus > Insecure > Indeterminate > Secure*`. The terminal hop's
   secure-negative kind (NoData vs NXDomain) is preserved when no
   stronger negative outcome supersedes it, so callers see the most
   specific successful classification.
3. **Loop detection by qname re-occurrence.** Tracking visited qnames
   in a set catches the common A → CNAME → A "ping-pong" without
   needing graph algorithms. RFC 1035 does not specify a precise
   loop rule; most validators settle for hop-count caps plus
   trivial re-visit detection.
4. **Hop cap at 10.** BIND uses 16 by default, unbound 12; we pick
   10 as a tighter default that still serves real-world chains and
   surfaces pathological cases quickly. The constant is exported as
   `MaxAliasHops` so callers can read it without depending on the
   string in `BogusReason`.
5. **DNAME synthesis follows RFC 6672 §5.3.1 strictly.** A DNAME at
   owner rewrites every name STRICTLY BELOW owner; a DNAME at qname
   itself does not synthesise. Mis-synthesis (qname does not end
   with owner) is treated as Bogus rather than silent fall-through.
6. **Alias signatures are zone-bound.** A CNAME at qname must verify
   under the current zone's keys. Cross-zone CNAMEs (where the
   target is in a different zone) trigger a fresh chain walk for
   the new qname on the next iteration; the previous zone's
   signature only had to cover the redirect itself.
7. **AliasStep carries a per-hop Verdict.** Worst-of combination
   computes the final verdict, but the per-hop Verdict lets callers
   pinpoint exactly which hop introduced the Insecure / Bogus
   contribution. The terminal hop is NOT recorded as an AliasStep
   (it is the answer itself); only the redirections are.
8. **No DS lookup for non-cut alias targets.** CNAME / DNAME targets
   often re-use the same zone or a near neighbour. The existing
   descend loop's "no DS → not a zone cut" handling continues to
   work because alias chasing is implemented above that layer.

**TS migration notes.**

- TS already parses CNAME and DNAME owner/value pairs in `zone/`;
  no new RR types needed.
- `synthesiseDNAMETarget` is plain label slicing — straightforward
  to port. The TS implementation should reuse the existing
  case-insensitive label compare.
- `Result.Aliases` is the only schema change at this stage. JSON
  consumers that ignore unknown fields keep working unchanged.
- A loop-detection set is a `Set<string>` in TS, lowercased to
  match the canonical form.
- The 10-hop cap is short enough to inline as a constant. The TS
  port can pick its own number but should document any deviation.

**Status.** Ships in dnsdata-go v0.2.0 (Week 5). Landed in dnsdata-js
[#23](https://github.com/shigeya/dnsdata-js/pull/23); CNAME / DNAME
chasing extends the existing `verifier.ts` chain walker rather than
introducing a new module.

**Tracking:** landed-upstream — issue [shigeya/dnsdata-js#9](https://github.com/shigeya/dnsdata-js/issues/9), PR [#23](https://github.com/shigeya/dnsdata-js/pull/23).

---

## UP-006

Wildcard-synthesised positive answer support. Detects responses
produced by wildcard expansion, reconstructs the wildcard owner so
the RRSIG over `*.<closest-encloser>` validates against records
appearing at the synthesised qname, and enforces the RFC 4035 §5.3.4
non-existence proof so the wildcard cannot be replayed at unrelated
names.

**Go source.** `dnssec/canon.go` (LabelCount, LastNLabels),
`dnssec/zone.go::CreateDigestTarget` (wildcard reconstruction
branch), `dnssec/zone.go::wireHeaderForOwner` (header construction
that decouples the owner from `rr.Label`), `verifier/wildcard.go`
(detectWildcard, proveQnameNonExistence),
`verifier/chain.go::resolveLeaf` (wildcard wiring),
`verifier/result.go::WildcardInfo`.

**Public API.**

```go
// dnssec
func LabelCount(name string) int
func LastNLabels(name string, n int) string

// verifier
type WildcardInfo struct {
    Source          string `json:"source"`
    ClosestEncloser string `json:"closestEncloser"`
    NextCloser      string `json:"nextCloser"`
    ProofReason     string `json:"proofReason"`
}

type Result struct {
    // ... existing fields ...
    Wildcard *WildcardInfo `json:"wildcard,omitempty"`
}
```

**Design decisions.**

1. **Wildcard handling lives in dnssec, detection lives in verifier.**
   The dnssec layer treats wildcard reconstruction as a pure
   property of `RRSIG.Labels`: when `Labels < LabelCount(name)`, the
   digest target is reconstructed at the wildcard owner. Signers
   that set `Labels` correctly produce matching digests; validators
   that read `Labels` produce matching digests. No new public method
   was needed. The verifier still needs to know synthesis occurred
   (to surface `Result.Wildcard` and to demand the non-existence
   proof), which is what `detectWildcard` does — by reading the same
   `Labels` field after a successful verify.
2. **No new verdict.** Wildcard synthesis with a valid non-existence
   proof is just Secure with an additional evidence field. This
   keeps the verdict enum at six states. Consumers who care about
   "did this answer come from a wildcard?" check `Result.Wildcard
   != nil`.
3. **Proof shapes are minimal.** RFC 4035 §5.3.4 requires proving
   the next-closer name does not exist. With NSEC that is a
   covering NSEC at any owner. With NSEC3 that is a covering NSEC3
   at H(next-closer). Both are existing primitives from UP-004.
4. **Detection runs only after positive verification.** This avoids
   doing closest-encloser computation on responses that will fail
   anyway, and matches what a real validator does in pipeline order.
5. **Reconstruction is bidirectional.** A signer that calls
   `Zone.CreateDigestTarget` with `rrsig.Labels` set to the wildcard
   semantics (excluding `*`) produces a wildcard-owner digest target
   from records at the wildcard owner. A validator that calls the
   same function on records at a synthesised qname with the
   matching `Labels` produces an identical digest target. Same
   function, same semantics on both sides.
6. **LabelCount / LastNLabels are exported.** Tests, signers, and
   other callers porting RFC 4034 §3.1.3 logic (e.g. wildcard
   support in NSEC validators) reuse the same helpers instead of
   reinventing the dot-splitting.

**TS migration notes.**

- The same Labels-driven branch in CreateDigestTarget translates
  literally: `if (rrsig.labels < labelCount(name)) { digestOwner =
  '*.' + lastNLabels(name, rrsig.labels); }`.
- `detectWildcard` is a one-liner that inspects `rrsig.labels` of
  whichever signature validated; the verifier-side wrapper can read
  the same array of signatures it already iterated.
- `proveQnameNonExistence` is structurally identical to the NXDOMAIN
  helper landed under UP-004; in many TS implementations it can be
  a thin re-export.
- The `WildcardInfo` JSON shape is small and additive; consumers
  ignoring unknown fields keep working unchanged.

**Status.** Ships in dnsdata-go v0.2.0 (Week 6). Landed in dnsdata-js
[#24](https://github.com/shigeya/dnsdata-js/pull/24); wildcard
synthesis extends the existing `dnssec_zone.ts` digest-target builder
and the `verifier.ts` chain walker. Coverage in
`tests/lib/verifier_wildcard.spec.ts`.

**Tracking:** landed-upstream — issue [shigeya/dnsdata-js#10](https://github.com/shigeya/dnsdata-js/issues/10), PR [#24](https://github.com/shigeya/dnsdata-js/pull/24).

---

## UP-007

### DoH (RFC 8484) client with provider failover

**Go source:** `resolver/doh/` (`doc.go`, `errors.go`, `client.go`,
`resolve.go`). Tests in `client_test.go`, `client_internal_test.go`,
`resolve_test.go`, `resolve_compat_test.go`. Reuses
`wire.BuildQuery` / `wire.ParseMessage` / `wire.RDataToString` with
`resolver/auth`.

**Why it matters for TS.** `dnsdata-js` currently ships
`packages/core/src/cli/resolver_doh.ts`, an old client that talks the
Google JSON DNS API and is wired only into the legacy `cli/` path. It
cannot satisfy the new `Verifier.Resolver` contract (which expects
`ResourceRecord[]` from a wire-format response) and predates the
shared EDNS(0)/DO query builder landed under UP-003. The Go side
already ships an RFC 8484 wire-format client; porting it back lets
the TS verifier consume DoH responses through the same surface as
the UDP/TCP auth client and unblocks deleting the legacy CLI
resolver.

**Public API surface.**

```go
type Client struct{ /* opaque */ }

func NewClient(opts ...Option) *Client
func (c *Client) Query(ctx context.Context, qname string, qtype uint16) ([]byte, error)
func (c *Client) QueryRaw(ctx context.Context, query []byte) ([]byte, error)
func (c *Client) Resolve(ctx context.Context, name string, qtype uint16) ([]*zone.ResourceRecord, error)
func (c *Client) Providers() []string

type Option func(*Client)
func WithHTTPClient(hc *http.Client) Option
func WithProviders(urls ...string) Option
func WithUserAgent(ua string) Option

func DefaultProviders() []string
const (
    DefaultGoogle     = "https://dns.google/dns-query"
    DefaultCloudflare = "https://cloudflare-dns.com/dns-query"
    DefaultQuad9      = "https://dns.quad9.net/dns-query"
    MediaType         = "application/dns-message"
)
```

**Design decisions worth carrying back to TS.**

1. **Wire format only.** POST with `Content-Type:
   application/dns-message`, body is exactly the bytes
   `wire.BuildQuery` produces, response is the raw DNS message. No
   JSON shim, no provider-specific parsers — the Google JSON path in
   `cli/resolver_doh.ts` is the legacy artefact to delete.
2. **Provider failover, in order.** `WithProviders(google, cf, q9)`
   (or the default list) is tried left to right. Network errors and
   non-2xx responses trigger failover; a 2xx with the right
   Content-Type returns immediately even when the embedded DNS RCODE
   is non-zero. RCODE != NOERROR is a DNS-level error, not a
   transport-level one — `Resolve` is what surfaces it as
   `ErrResolverResponse`.
3. **Errors compose via `errors.Join`.** `ErrAllProvidersFailed` is
   joined with the first inner error (`ErrUnexpectedStatus`,
   `ErrUnexpectedContentType`, or transport error) so
   `errors.Is(err, ErrAllProvidersFailed)` AND
   `errors.Is(err, ErrUnexpectedStatus)` both hold simultaneously.
   In TS the equivalent is subclass + `.cause`, mirroring the
   `AuthAllServersFailedError` shape from UP-003.
4. **EDNS(0) + DO bit in every query.** Built once by
   `wire.BuildQuery`, which is the same function the auth client
   uses, so the TS port should call the existing `build_query` /
   `build_query_with_id` rather than re-encoding the OPT record.
5. **No filesystem, no init() side effects.** Per DESIGN.md MUST
   NOT 23. TS port should match: no module-load `register_*` calls,
   no stdout writes — pure transport.
6. **Authority section is surfaced.** `Resolve` returns answer +
   authority records concatenated so the verifier can locate
   NSEC / NSEC3 negative proofs (RFC 4035 §3.1.3). Additional
   section is intentionally dropped (glue + EDNS OPT, neither part
   of the validated rrset surface). This is the same shape the
   auth resolver ships under UP-003.
7. **HTTP-client injection for tests.** `WithHTTPClient` accepts a
   stubbed `*http.Client` so `httptest.Server` can drive the
   coverage. In TS the equivalent is an injected `fetch` function
   (`fetch_fn?: FetchFn`); production callers get
   `globalThis.fetch` (Node ≥ 18, browsers), tests pass a stub.
8. **64 KiB response cap.** `io.LimitReader(resp.Body, 64*1024)`
   defends against pathological providers. TS port should slice the
   ArrayBuffer to the same cap.

**TS migration notes.**

- Use Node's built-in `fetch` (≥ 18). The constructor should accept
  a `FetchFn` for tests and surface a typed error when no fetch is
  available, instead of crashing at first use.
- `context.Context` cancellation → `AbortSignal`. Compose the
  caller's signal with a per-request timeout via `AbortController`.
- `http.NewRequestWithContext` POST with `Uint8Array` body works
  out of the box in undici (Node fetch backend).
- For matching the file split, the natural TS shape is:
  - `src/lib/resolver/doh/errors.ts` ⇄ `errors.go`
  - `src/lib/resolver/doh/client.ts` ⇄ `client.go`
  - `src/lib/resolver/doh/resolve.ts` ⇄ `resolve.go` (via
    TypeScript declaration merging on `DoHClient.prototype.resolve`)
  - `src/lib/resolver/doh/index.ts` barrel that imports `resolve.ts`
    so any consumer pulling `DoHClient` also gets the method.
- Method value satisfies `verifier.Resolver.query`:
  `new Verifier({ resolver: { query: client.resolve.bind(client) } })`.

**Status.** Ships in dnsdata-go v0.1.0. Landed in dnsdata-js
P1 of `REFACTOR_PLAN.md` as `packages/core/src/lib/resolver/doh/`
with paired spec files under `tests/lib/resolver/doh/`. The later
refactor moved it out of `lib/` to `packages/core/src/resolver/doh/`.

**Tracking:** landed-upstream in dnsdata-js `23297ad` (committed
directly to `main`; no separate PR).

---

## UP-008

### Pluggable Cache layer for the verifier (DESIGN.md SHOULD #13)

**Go source:** `verifier/cache.go`, `verifier/verifier.go::WithCache`,
`verifier/chain.go::loadRecords` (cache lookup + put around the
`Resolver.Query` call, plus `applyRecords` helper shared with the
fresh-fetch path). Tests in `verifier/cache_test.go`.

**Why it matters for TS.** Validating many domains in a batch (the
primary mailsec-probe use case) re-walks the same root and TLD
DNSKEY/DS rrsets per call. The `Validate` outer loop already
restarts from the root on every alias hop. Without a cache the
verifier issues O(zones × validate-calls) resolver requests against
data that is essentially immutable for the duration of a batch.
A pluggable cache lets a caller share one in-memory store across
calls and reduce the cost to the leaf path.

**Public API surface.**

```go
type Cache interface {
    Get(name string, qtype uint16) (records []*zone.ResourceRecord, ok bool)
    Put(name string, qtype uint16, records []*zone.ResourceRecord)
}

type MemoryCache struct{ /* opaque */ }

func NewMemoryCache() *MemoryCache
func (c *MemoryCache) Len() int

func WithCache(c Cache) Option
```

`verifier.WithCache(nil)` is equivalent to not passing the option —
the verifier behaves as if no cache layer existed.

**Design decisions worth carrying back to TS.**

1. **(name, qtype) granularity.** The smallest meaningful unit is one
   rrset, and the verifier already issues one resolver query per
   rrset. Per-record caching would require re-sorting / re-grouping
   on every read; per-zone caching would force callers to track zone
   cuts. (name, qtype) lines up 1:1 with `Resolver.Query`'s shape.
2. **NODATA is a valid cache entry.** A successful resolver response
   with zero records is materially different from "we never asked".
   `Get` MUST signal a hit (`ok=true` in Go, non-`undefined` in TS)
   even when the records list is empty. Tests assert this directly.
3. **Errors are never cached.** Only successful resolver responses
   feed `Put`. A failure leaves the cache untouched so the next
   call has a chance to retry the underlying transport.
4. **No TTL by default.** The DESIGN clause specifically calls out
   "across a batch run". `MemoryCache` is unbounded and entries
   never expire; callers who need TTL-aware behaviour layer their
   own implementation behind `Cache`. The interface intentionally
   does not surface TTL — implementations inspect
   `ResourceRecord.TTL` themselves if they want it.
5. **Concurrency.** The chain walker itself is single-goroutine per
   `Validate` call, but real callers fan out across goroutines.
   `MemoryCache` uses `sync.RWMutex`; the interface contract says
   implementations MUST be safe for concurrent Get/Put.
6. **Shared `applyRecords` helper.** Cache hits and fresh fetches
   both flow through the same record-application path so
   `result.Evidence` is populated identically. A caller cannot tell
   a cached run from a cold one by inspecting the Result. This is
   what lets the cache be added without changing any existing test
   expectations.
7. **`WithCache(nil)` is a no-op.** Defensive: callers that build
   options programmatically can pass an optional cache without
   special-casing the nil branch on their end.

**TS migration notes.**

- The Go `(records, ok)` tuple maps to TS `records | undefined`:
  `undefined` means miss, an empty array means NODATA hit. This is
  the most idiomatic shape and avoids a tuple wrapper.
- `MemoryCache` uses a `Map<string, ResourceRecord[]>` keyed by
  `${name} ${qtype}` (a literal space is illegal in a normalised
  DNS name per RFC 1035 §2.3.1, so the separator is unambiguous).
  No external dependency.
- `VerifierOptions.cache?: Cache` is the natural injection point;
  nullish is treated as "no cache".
- TS does not need a separate concurrency story because the JS
  event loop serialises operations on a Map; the same interface
  contract still holds for consumers that share a cache across
  await points.

**Status.** Shipped in dnsdata-go
[#21](https://github.com/shigeya/dnsdata-go/pull/21) and ported to
dnsdata-js [#25](https://github.com/shigeya/dnsdata-js/pull/25)
(`packages/core/src/verifier/cache.ts` with paired spec at
`tests/verifier/verifier_cache.spec.ts`). Both PRs landed on the
respective `main` branches.

**Tracking:** landed-upstream.

---

## UP-009

### Resolver response shape with AD and RCode

**Go source:** new package `resolver/` with `type Response { Records, AD, RCode }`. Both `resolver/doh.Client.Resolve` and `resolver/auth.Client.Resolve` now return `(resolver.Response, error)`. `verifier.Resolver.Query` / `verifier.ResolverFunc` signatures updated in lockstep. RCODE classification moves from the resolver layer to `verifier/chain.go::loadRecords`.

**Why it matters for TS.** The TS resolver clients return only the records slice today; AD and RCode are dropped on the floor. The Go consumer (mailsec-probe `internal/probe/dnsclient`) needs both:

- **AD bit** is the entire signal for `--dnssec-mode ad-only`, the default DNSSEC observation path in mailsec-probe. Without it the resolver layer cannot supply DNSSEC information without re-parsing the wire message.
- **RCode** distinguishes NXDOMAIN, NODATA, SERVFAIL, REFUSED in the JSON output and lets the probe layer (not the transport) decide how to treat each.

Returning non-zero RCODE as an error also conflates "I couldn't reach a server" with "the server told me NXDOMAIN", which forced callers to parse error strings to recover RCode. The new shape keeps transport errors as `error` and treats every parsed DNS response — including SERVFAIL — as data.

**API surface (Go).**

```go
// resolver/resolver.go
package resolver

type Response struct {
    Records []*zone.ResourceRecord
    AD      bool
    RCode   uint8
}

// resolver/doh and resolver/auth
func (c *Client) Resolve(ctx, name, qtype) (resolver.Response, error)

// verifier/resolver.go
type Resolver interface {
    Query(ctx, name, qtype) (resolver.Response, error)
}
type ResolverFunc func(ctx, name, qtype) (resolver.Response, error)
```

**RCODE policy.** The resolver layer never errors on a non-zero RCODE. `verifier/chain.go::loadRecords` treats `RCode == 0` and `RCode == 3` (NXDOMAIN) as "no records present" — both go through the existing NODATA / NXDOMAIN paths with NSEC/NSEC3 proofs — and joins `ErrResolver` for any other non-zero value (SERVFAIL, REFUSED, etc.) where chain validation cannot proceed.

**TS migration notes.**

- TS already has typed wire parsing, so exposing `AD` / `RCode` on the resolver response object is a small additive change.
- TS today throws on non-zero RCODE in the DoH client; mirror the Go behaviour by returning `{ records, ad, rcode }` and letting the verifier classify.
- The verifier-side RCODE policy (only `0` and `3` are non-fatal) should match Go exactly to keep the four-state Verdict contract identical across siblings.
- The `Cache` interface continues to cache only the records slice, not the full Response. AD is per-query and verifier doesn't need to reuse it; RCode is implicit (cache only stores hits).

**Status.** Shipped in dnsdata-go and ported to dnsdata-js
[#28](https://github.com/shigeya/dnsdata-js/pull/28)
(`packages/core/src/resolver/response.ts`), released in v0.6.0.

**Tracking:** landed-upstream.

---

## UP-010

### RFC 3597 unknown types as first class

**Go source:** `types/rfc3597.go`, `types/rrtype.go::StringToRRType`, `types/rrclass.go::StringToRRClass`, `zone/generic.go`, `zone/rr.go::{Handler,WireBody,String}`, `zone/svcb.go::svcbFromRData`, `dnssec/zone.go::SignRR`, `dnssec/rrsig.go::ValueString`, `wire/rdata.go::FormatGenericRData`. Shared vectors: `testdata/rdata_roundtrip.json`.

**Why it matters.** A type without a mnemonic (for example an unassigned or private-use type that carries TLSA-shaped RDATA) could not travel through the library:

- `StringToRRType("TYPE65400")` failed, so the zone parser silently dropped the line, and `SignRR` failed on `RRTypeToString(typeCovered)` for any such RRset.
- `RDataToString` renders every type it has no decoder for (TLSA, SMIMEA, SVCB, HTTPS, unknown) as `\# <len> <hex>`, but nothing accepted that form back: the TLSA / SVCB handlers failed to parse it and `WireBody` wrote nothing. A validator that rebuilds RRsets from received data therefore produced a wrong digest target and reported a correctly signed RRset as Bogus. This is the same class of hole as UF-004.

**API surface (Go).**

```go
// types
func StringToRRType(s string) (uint16, error)   // now also TYPE<n>, case-insensitive
func StringToRRClass(s string) (uint16, error)  // now also CLASS<n>
func RRTypeName(t uint16) string                // mnemonic or TYPE<n>, never fails
func RRClassName(c uint16) string               // mnemonic or CLASS<n>

// wire
func FormatGenericRData(rdata []byte) string    // `\# <len> <hex>` (was private rfc3597)

// zone
func ParseGenericRData(value string) (rdata []byte, isGeneric bool, err error)
func NewResourceRecordFromRData(label string, ttl uint32, class, rrtype uint16, rdata []byte) (*ResourceRecord, error)
func (rr *ResourceRecord) GenericRData() ([]byte, bool, error)
func (rr *ResourceRecord) TXTStrings() ([]string, error)
```

**Behaviour.**

- `WireBody` checks for the generic form first and writes the octets verbatim for **any** type, ahead of any handler. The octets never pass through a re-encoding, so the RFC 4034 §6.2 canonical form of received RDATA (TLSA, SVCB, TXT and unknown types are not lower-cased) is preserved. A declared length that does not match the hex is `ErrPresentationFormat`.
- `Handler()` decodes a generic value by type when a handler is registered for it: TLSA / SMIMEA and SVCB / HTTPS from their octets, and any type that `RDataToString` decodes (DNSKEY, RRSIG, DS, NSEC, …) through its presentation form. Registration stays opt-in; with no handler registered, `Handler()` still returns nil.
- Every place that prints a type or class name falls back to `TYPE<n>` / `CLASS<n>`: `ResourceRecord.String`, RRSIG type covered (`SignRR`, `ValueString`, `RDataToString`), and NSEC / NSEC3 bitmaps. NSEC / NSEC3 / CSYNC bitmap parsing accepts `TYPE<n>` through `StringToRRType`.

**Round-trip property.** `zone/roundtrip_test.go` runs every vector in `testdata/rdata_roundtrip.json` through wire → `RDataToString` → `NewResourceRecord` → `WireBody`, and again through the generic form of the same octets, and requires byte equality both ways. The file is meant to be copied byte-identical into dnsdata-js so both siblings run the same vectors.

**TS migration notes.**

- `StringToRRType` / `StringToRRClass` in `dns_type_table.ts` gain the `TYPE<n>` / `CLASS<n>` branch; keep the typed error for anything else (UF-003).
- `ResourceRecord.get_wire_body` should test for `\#` before dispatching to a handler or the built-in encoders.
- Load the shared JSON vectors from the spec rather than transcribing them.

**Tracking:** landed-upstream in dnsdata-js `a5ea02d`. The vectors are at `packages/core/tests/testdata/rdata_roundtrip.json` (byte-identical) and run from `tests/zone/roundtrip.spec.ts`.

---

## UP-011

### Strict master-file reader

**Go source:** `zone/strict.go`.

**Why it matters.** `ReadString` skips any line it cannot parse, so a record of a type the reader does not know simply disappears and the caller only notices when a later lookup or signature fails. Tests and zone generators need a reader that fails loudly at the offending line.

**API surface (Go).**

```go
type ParseError struct {
    Line int    // first physical line of the record, 1-based
    Text string
    Err  error  // wraps ErrPresentationFormat or ErrRDataFormat
}

func (z *Zone) ReadStringStrict(text string) error
```

**Behaviour.** Same syntax as `ReadString` (`$ORIGIN`, `$TTL`, `;` comments, parenthesised continuations, owner inherited from a leading blank, `@`), plus: `;` / `(` / `)` inside quotes are data; the class may be any mnemonic or `CLASS<n>`; TTL and class may appear in either order. Rejected: unknown type or class, relative owner without `$ORIGIN`, empty labels, no TTL and no `$TTL`, missing or malformed RDATA, generic RDATA whose length does not match, a type with no encoder (the record is encoded once as a check), unbalanced parentheses, and any other directive (`$INCLUDE`, `$GENERATE`). The zone is modified only if the whole text parses. Names inside RDATA are not qualified with `$ORIGIN` (neither reader does).

`ReadString` is unchanged.

**TS migration notes.** Add `read_string_strict` next to `read_string` in `dns_zone.ts` with a `DNSZonePresentationFormatError` subclass that carries the line number.

**Tracking:** landed-upstream in dnsdata-js `5bcfd8c` (`Zone.read_string_strict`, `DNSZoneParseError`).

---

## UP-012

### Deterministic, canonical zone output

**Go source:** `zone/canonical.go`, `dnssec/canon.go::CompareCanonicalNames`.

**Why it matters.** `Zone.Print` and `AllRecords` follow map iteration order, so a generated zone file differs from run to run and cannot be fixed as a test vector or diffed.

**API surface (Go).**

```go
func CompareCanonicalNames(a, b string) int                 // RFC 4034 §6.1
func (z *Zone) RecordsCanonical() ([]*ResourceRecord, error)
func (z *Zone) PrintCanonical(onlyType uint16) (string, error)
```

**Behaviour.** Order is owner (canonical name order), type, class, then RDATA octets (RFC 4034 §6.3). Exact duplicates are emitted once. A record that fails to encode is an error, since its position would be undefined. `Print` and `AllRecords` are unchanged. `dnssec.CompareCanonicalNames` now delegates to the zone function; results are identical.

**TS migration notes.** The TS zone keeps records in a `Map`, which is insertion-ordered, so its output is stable but still not canonical; add the same pair of functions.

**Tracking:** landed-upstream in dnsdata-js `5bcfd8c` (`Zone.records_canonical`, `Zone.print_canonical`, `compare_canonical_names`).

---

## UP-013

### Zone signer

**Go source:** `dnssec/signer/` (`key.go`, `bind.go`, `ds.go`, `nsec.go`, `sign.go`).

**Why it matters.** The library could verify signed data but not produce it, beyond the single-RRset `Zone.SignRR`. Tests of validators, and anything that needs a self-contained signed hierarchy (a private root, a test TLD, a leaf zone), had to hand-assemble keys, DS records, NSEC chains and signatures.

**API surface (Go).**

```go
const FlagZone, FlagSEP, FlagsKSK (257), FlagsZSK (256) uint16
const DigestSHA256 (2), DigestSHA384 (4) uint8

type Key struct {
    Owner     string
    Flags     uint16
    Algorithm uint8
    PublicKey []byte
    // private key unexported
}
func GenerateKey(owner string, algorithm uint8, flags uint16) (*Key, error) // 13, 14, 15, 8, 10
func NewKey(owner string, flags uint16, algorithm uint8, priv crypto.PrivateKey) (*Key, error)
func ParsePKCS8PEM(owner string, flags uint16, algorithm uint8, pemBytes []byte) (*Key, error)
func ParseBINDPrivate(owner string, flags uint16, text []byte) (*Key, error)
func (k *Key) PKCS8PEM() ([]byte, error)
func (k *Key) KeyTag() uint16
func (k *Key) IsKSK() bool
func (k *Key) DNSKEYValue() string
func (k *Key) DNSKEYRecord(ttl uint32) (*zone.ResourceRecord, error)
func (k *Key) DS(digestType uint8) (string, error)
func (k *Key) AnchorDS(digestType uint8) (dnssec.AnchorDS, error)
func RootAnchors(keys ...*Key) (*dnssec.RootAnchors, error)

type Options struct {
    Inception, Expiration time.Time // required
    DNSKEYTTL, NSECTTL    uint32    // 0 = derive from the SOA
}
func BuildNSEC(z *zone.Zone, apex string, ttl uint32) ([]*zone.ResourceRecord, error)
func SignZone(z *zone.Zone, apex string, keys []*Key, opts Options) (*zone.Zone, error)
```

**Design decisions.**

- **No clock.** The signer never reads the time; the caller passes the RRSIG window, so expired and not-yet-valid signatures can be produced on purpose for negative tests.
- **Fixed keys.** `ParseBINDPrivate` and `ParsePKCS8PEM` load a known key, so signed zones can be fixed as vectors. ECDSA signatures are still randomised; Ed25519 signatures are deterministic.
- **What is signed.** Every authoritative RRset; at a delegation only DS and NSEC; nothing below a delegation (glue). With both KSKs and ZSKs, KSKs sign DNSKEY and ZSKs everything else; otherwise every key signs every RRset (CSK). RRSIG `Labels` excludes the root and a leading wildcard, so the root and wildcard owners are signed correctly (the older `NewRRSig` counted dots; it was brought in line in UF-016).
- **NSEC chain.** Canonical order, last NSEC back to the apex, RRSIG and NSEC always in the bitmap, only NS / DS at a delegation, no NSEC for glue or empty non-terminals; TTL = min(SOA TTL, SOA MINIMUM) per RFC 9077.
- **Re-signing.** `SignZone` returns a new zone and drops RRSIG / NSEC / NSEC3 / NSEC3PARAM from its input, so a signed or tampered zone can be signed again. It registers the bundled handlers, as `NewVerifier` does.
- NSEC3 is not implemented yet.

**Independent checks.** When BIND's tools are installed the tests compare keys and DS with `dnssec-keygen` / `dnssec-dsfromkey`, and run `named-checkzone` and `dnssec-verify` over `PrintCanonical` output of a signed zone that has a signed and an unsigned delegation, glue, a wildcard, and a TYPE65400 RRset whose members differ in length (the case UF-005 fixes).

**TS migration notes (UP-013).** `dnssec_key_loader.ts` already covers the BIND format; the new parts are generation, PKCS#8 export, DS / anchor derivation, `build_nsec` and `sign_zone`. Node's `crypto.generateKeyPairSync` / `crypto.sign` cover all three algorithm families; WebCrypto lacks Ed25519 on some runtimes.

**Tracking:** landed-upstream in dnsdata-js `4faff87` (the `signer` namespace, `packages/core/src/dnssec/signer/`). As in Go, `sign_zone` / `build_nsec` register the bundled handlers themselves.

---

## UP-014

### In-memory authority and private-root validation

**Go source:** `resolver/memory/` (`memory.go`, `index.go`, `answer.go`), tests and `Example` in the same package; shared vectors in `testdata/signed/`.

**Why it matters.** The verifier's tests fed it hand-built `(name, qtype) → records` maps, which only answer the queries a test author anticipated. An authority that answers like a real server lets a signed hierarchy — including a private root used as the trust anchor — be validated end to end offline, and exposes problems a map hides (the duplicate-NSEC case behind UF-005 appeared this way).

**API surface (Go).**

```go
package memory

var ErrConfig error
type Option func(*config)
func WithZone(apex string, z *zone.Zone) Option
func WithFault(name string, qtype uint16, rcode uint8) Option
func New(opts ...Option) (*Authority, error)
func (a *Authority) Query(ctx context.Context, name string, qtype uint16) (resolver.Response, error)
```

**Behaviour.** The deepest zone containing the name answers, except that a DS query for a zone apex goes to the parent. Within a zone: at or below a delegation point → referral (NS plus the signed DS, or the NSEC proving no DS); an existing name → the RRset with its RRSIGs, else a CNAME, else NODATA with the name's NSEC; an empty non-terminal → NODATA with the spanning NSEC; below a DNAME → the DNAME; otherwise wildcard synthesis from `*.<closest encloser>` (answer and RRSIG rewritten to the query name, plus the NSEC covering the next closer name), or NXDOMAIN with the NSECs covering the name and the wildcard. A name outside every zone gets REFUSED; `WithFault` returns a fixed RCODE. Responses are fresh copies; the authority is immutable after `New` and safe for concurrent use. NSEC3 proofs came later (UP-018).

**Private root as trust anchor (C-9).** No verifier change was needed: `signer.RootAnchors(rootKSK)` → `verifier.WithTrustAnchors`, and `verifier.WithClock` pins the time. Covered by `TestHierarchy_Verdicts` (Secure, SecureNoData, SecureNXDomain, wildcard, CNAME, unsigned delegation → Insecure), `TestHierarchy_TamperedRRsetIsBogus`, `TestHierarchy_ExpiredSignatureIsBogus`, `TestHierarchy_PrintAndReadBack`, and the package `Example`.

**Shared vectors.** `testdata/signed/` holds a private root, `test.` and `example.test.` as canonical master files, the BIND keys that signed them (test keys only), `root-anchors.json`, and `cases.json` (query, clock, expected verdict). `TestSignedVectors` validates every case from those files; `go test ./resolver/memory -run TestSignedVectors -update` regenerates them. BIND's `dnssec-verify` accepts all three zones (`-z` for the two single-key zones).

**TS migration notes.** A `MemoryAuthority` implementing the TS `Resolver` interface with the same selection rules; load `testdata/signed/` unchanged and assert the same verdicts.

**Tracking:** landed-upstream in dnsdata-js `14638e0` (the `memory` namespace, `packages/core/src/resolver/memory/`). The vectors are at `packages/core/tests/testdata/signed/` (byte-identical); all nine cases give the same verdicts.

---

## UP-015

### The validated answer on `Result`

**Go source:** `verifier/result.go` (`Answer`, `AnswerRecord`, `AnswerSignature`), `verifier/answer.go`, `verifier/chain.go::{resolveLeaf,Validate}`.

**Why it matters.** `Result` said whether an RRset was Secure but not what the RRset was, so a consumer had to query the name again and use data that was never validated — possibly different data.

**API surface (Go).**

```go
type Result struct {
    // …existing fields…
    Answer *Answer `json:"answer,omitempty"` // only when Verdict == VerdictSecure
}
type Answer struct {
    Name       string            `json:"name"`
    Type       uint16            `json:"type"`
    Records    []AnswerRecord    `json:"records"`
    Signatures []AnswerSignature `json:"signatures"`
}
type AnswerRecord struct {
    Name  string `json:"name"`
    TTL   uint32 `json:"ttl"`
    Class uint16 `json:"class"`
    Type  uint16 `json:"type"`
    Value string `json:"value"` // presentation form as received
    RData []byte `json:"rdata"` // RDATA octets the signature covered; base64 in JSON
}
type AnswerSignature struct {
    KeyTag     uint16    `json:"keyTag"`
    Algorithm  uint8     `json:"algorithm"`
    Signer     string    `json:"signer"`
    Labels     uint8     `json:"labels"`
    Inception  time.Time `json:"inception"`  // UTC, RFC 3339 in JSON
    Expiration time.Time `json:"expiration"`
}
```

**Behaviour.** Set only when the final verdict is Secure, so it never carries unvalidated data; `omitempty` keeps every other Result's JSON unchanged. After CNAME / DNAME hops it is the terminal RRset; for a wildcard answer, the synthesised RRset at the query name (the RRSIG `Labels` shows the synthesis). `Signatures` lists each RRSIG over the RRset that verifies on its own at the verifier's clock. For a type the library does not decode, `Value` stays in RFC 3597 form and `RData` is its exact octets. mailsec-probe's tests pass unchanged against this version.

**TS migration notes.** Add `answer?: Answer` to the TS `Result`; represent `rdata` as base64 and the window as ISO 8601 strings so the JSON matches.

**Tracking:** landed-upstream in dnsdata-js `aba7822` (`Result.answer`; JSON keys and timestamp form match Go).

---

## UP-016

### Optional CD bit on queries

**Go source:** `wire/query.go` (`FlagCD`, `QueryOptions`, `BuildQueryWithOptions`), `resolver/doh/client.go` and `resolver/auth/client.go` (`WithCheckingDisabled`).

**Why it matters.** A validating recursive resolver answers SERVFAIL for data it judges bogus, so a caller that validates by itself never sees the data or learns why. With the CD bit (RFC 4035 §3.2.2) the resolver returns the data and the caller's verifier decides.

**API surface (Go).**

```go
const FlagCD uint16 = 0x0010
type QueryOptions struct{ CheckingDisabled bool }
func BuildQueryWithOptions(id uint16, qname string, qtype uint16, opts QueryOptions) ([]byte, error)
// package doh and package auth (and later dot):
func WithCheckingDisabled(cd bool) Option
```

**Behaviour.** Off by default; `BuildQueryWithID` delegates with zero options, so existing queries are byte-identical. The DoH client's `Query` uses `BuildQueryWithOptions(RandomQueryID(), …)`. Tests check that CD changes only the header and that each client puts it on the wire.

**TS migration notes.** `FLAG_CD`, `QueryOptions { checking_disabled? }`, `build_query_with_options`; `checking_disabled` on `DoHClientOptions` and `AuthClientOptions`.

**Tracking:** landed-upstream in dnsdata-js `2a8e6f7`.

---

## UP-017

### TLSA / SMIMEA and SVCB / HTTPS presentation

**Go source:** `wire/rdata_svcb.go` (`decodeTLSA`, `decodeSVCB`), cases in `wire/rdata.go::RDataToString`.

**Why it matters.** These types came out of `RDataToString` in the RFC 3597 generic form, which round-trips but is unreadable in logs and reports, and is not what other tools print.

**Behaviour.** TLSA / SMIMEA: `usage selector matching-type hex` (RFC 6698 §2.2, RFC 8162 §2). SVCB / HTTPS: `priority target key=value ...` (RFC 9460 §2.1) with the registered mnemonics and `keyNNNNN`, the latter with a hex value — the form `zone.ParseSVCB` reads. RDATA that form would not reproduce octet for octet stays generic: keys out of order, an ALPN id with `,`, `"`, `\`, whitespace or non-ASCII, an IPv4-mapped `ipv6hint`, a target the parser would rewrite (compression; upper case until UF-008), empty TLSA certificate data. Malformed RDATA also stays generic instead of failing, so one bad record does not fail a resolver response. The round-trip property (wire → presentation → `NewResourceRecord` → wire) holds for every shared vector; new vectors "SVCB all keys", "SVCB keys out of order", "TLSA empty data".

**TS migration notes.** `rdata_to_string` gains the same cases (`wire/rdata_svcb.ts`); `zone/generic.ts::tlsa_presentation` is replaced by it. Assert the same bytes and strings as `wire/rdata_svcb_test.go`.

**Tracking:** landed-upstream in dnsdata-js `4a08085`.

---

## UP-018

### NSEC3 signing and NSEC3 proofs from the in-memory authority

**Go source:** `dnssec/signer/nsec3.go` (`NSEC3Options`, `BuildNSEC3`), `dnssec/signer/sign.go` (`Options.NSEC3`, chain-record signing), `resolver/memory/nsec3.go` and `resolver/memory/answer.go` (proofs).

**Why it matters.** Most signed zones use NSEC3, and the verifier's NSEC3 paths could only be tested with hand-built records. Signing with NSEC3 and answering with NSEC3 proofs lets those paths run end to end offline, opt-out included.

**API surface (Go).**

```go
type NSEC3Options struct {
    Iterations uint16
    Salt       []byte
    OptOut     bool
}
type Options struct {
    // …existing fields…
    NSEC3 *NSEC3Options // nil: NSEC (default); &NSEC3Options{}: RFC 9276
}
func BuildNSEC3(z *zone.Zone, apex string, ttl uint32, params NSEC3Options) ([]*zone.ResourceRecord, error)
```

**Behaviour.** One NSEC3 per authoritative name and per empty non-terminal above one, owned by the base32hex hash under the apex, linked in hash order and closed into a ring, plus an NSEC3PARAM at the apex (flags 0). The bitmap lists the types at the name (only NS and DS at a delegation), RRSIG only where the name has a signed RRset, and NSEC3PARAM at the apex; an empty non-terminal's is empty. With `OptOut`, delegations without DS (and empty non-terminals only above them) leave the chain and every NSEC3 has the flag. TTL is the RFC 9077 one, as for NSEC. A hash collision is an error. Every NSEC3 and the NSEC3PARAM are signed. BIND's `dnssec-verify` accepts both profiles.

The memory authority, for a zone with NSEC3 records, answers with RFC 5155 §7.2 proofs: the matching NSEC3 for NODATA, an empty non-terminal and a delegation without DS; the closest provable encloser proof where no NSEC3 matches (opt-out); the closest encloser proof plus the wildcard cover for NXDOMAIN; the next-closer cover for a wildcard answer, with the encloser and wildcard match for wildcard NODATA. NSEC zones get the answers they always did.

**Acceptance.** The hierarchy verdict table runs against NSEC3 (RFC 9276, and salt with iterations) with the same verdicts as NSEC. Under opt-out, names whose next closer name is only covered come out Insecure with an opt-out reason (RFC 5155 §9.2: they may be insecure delegations), names with a matching NSEC3 stay Secure.

**TS migration notes.** `SignOptions.nsec3?: NSEC3Options` (`iterations`, `salt`, `optOut`), `signer.build_nsec3`; the memory authority's `ZoneIndex` keeps an NSEC3 chain. Same verdict table.

**Tracking:** landed-upstream in dnsdata-js `0e76011`.

---

## UP-019

### DNS-over-TLS client

**Go source:** `resolver/dot/` (`client.go`, `errors.go`); `resolver/internal/stream` (length framing, shared with `resolver/auth`'s TCP path) and `resolver/internal/message` (response → `resolver.Response`, shared by auth, DoH and DoT).

**Why it matters.** Some networks block or intercept port 53 and some callers need an encrypted, authenticated channel to a chosen resolver without HTTP. DoT is the plain-DNS counterpart of the DoH client.

**API surface (Go).**

```go
package dot

const DefaultPort = "853"
const DefaultTimeout = 5 * time.Second
var ErrDoT, ErrNoServers, ErrAllServersFailed, ErrResponseTooShort, ErrIDMismatch, ErrResolverResponse error
type Option func(*Client)
func WithServers(addrs ...string) Option
func WithTLSConfig(cfg *tls.Config) Option
func WithTimeout(d time.Duration) Option
func WithCheckingDisabled(cd bool) Option
func NewClient(opts ...Option) *Client
func (c *Client) Servers() []string
func (c *Client) Query(ctx context.Context, qname string, qtype uint16) ([]byte, error)
func (c *Client) QueryRaw(ctx context.Context, queryID uint16, query []byte) ([]byte, error)
func (c *Client) Resolve(ctx context.Context, name string, qtype uint16) (resolver.Response, error)
func NormalizeAddr(addr string) string
```

**Behaviour.** Each query opens a TLS connection (one per query; no reuse yet), writes the length-prefixed query in one write (RFC 7766 §8) and reads one response. The server is authenticated as in RFC 8310's strict profile: the certificate chains to a trusted root (`RootCAs` for a private CA) and matches the configured `ServerName` or the host dialed (an IP address is checked against IP SANs); TLS 1.2 or later. Servers are tried in order; the error of an all-fail run joins `ErrAllServersFailed` with the first failure. A non-zero RCODE is data. The auth client's TCP path now uses the same framing, so prefix and query go in one write there too; its results and errors are otherwise unchanged.

**TS migration notes.** `DoTClient` over Node's `tls` with `rejectUnauthorized`, `minVersion: 'TLSv1.2'`, no SNI for an address; options `servers`, `tls` (`ca`, `servername`), `timeout_ms`, `checking_disabled`; errors as `DoTResolverError` subclasses. Node cannot create certificates, so the TS tests use a self-signed test certificate as a fixture.

**Tracking:** landed-upstream in dnsdata-js `b338bc2`.

---

## UP-020

### `dnsview` diagnostic command

**Go source:** `cmd/dnsview/` (`main.go`, `run.go`).

**Why it matters.** When a verdict looks wrong, the first question is what the verifier saw and concluded for one query against one server. Writing a throwaway program for that each time is wasteful; a small command that prints the `Result` as is answers it, and the same command in both implementations lets the two be compared on the same server.

**Interface.**

```
dnsview -server ADDR [-type A,AAAA] [-anchors FILE] [-cd] [-timeout 10s] NAME...
```

- `-server` is required (no default server). `ip` or `ip:port`; port 53 by default. The `server` field carries the normalised `ip:port`.
- Transport is the auth client only: UDP, retried over TCP when truncated. No DoH / DoT.
- `-type`: comma-separated; each item is upper-cased and passed to `types.StringToRRType`, so mnemonics and `TYPE<n>` work in any case. Default `A`.
- `-anchors`: a root-anchors JSON file (`dnssec.ReadAnchors`); without it `dnssec.BuiltinRootAnchors()`. Nothing under `~/.dnsdata/` is read implicitly.
- `-cd`: the CD bit (`auth.WithCheckingDisabled`). `-timeout`: per query, default 10s.

**Output.** JSON Lines, one per (NAME, type) in argument order:

```json
{"query":{"name":"example.com.","type":"A"},"server":"192.0.2.53:53","result":{"verdict":"secure", …}}
```

`query.type` is the mnemonic (`TYPE<n>` for types without one). `error` appears only when `Validate` returned an error; `result` is the `verifier.Result` marshalled as is (DESIGN.md MUST 10), `null` when no Result came back. Exit status 0 when every query produced a result without error, 1 otherwise, 2 on a usage error.

**DESIGN.md.** MUST NOT 20 (`os.Exit`) and 24 (stdout / stderr) bind the library packages; `cmd/` is outside them. The command lives in the same module.

**Tests.** `cmd/dnsview/run_test.go` serves `testdata/signed/` from `resolver/memory` and checks each case of `cases.json` at its clock: the verdict and the fields that verdict carries (answer for secure, negativeReason, insecureAt, bogusAt / bogusReason), that `result` is byte-identical to `json.Marshal` of the `Result`, one line per name × type, per-line errors with exit 1, and usage errors.

**TS migration notes.** `packages/core/src/cli/dnsview.ts`, exposed as `"bin": {"dnsview": "dist/cli/dnsview.js"}`. Call `registerAllHandlers()` before validating; upper-case the type before `StringToRRType`. Differences in the JSON between the two (empty chain / evidence, timestamp precision, key order) are not aligned now; the outputs are compared by meaning, and both must give the same verdicts on `testdata/signed/`. The TS flags are parsed as Go's `flag` package does (`-name value`, `-name=value`, `--name`; parsing stops at the first non-flag), and `-timeout` takes Go-style durations. Where the TS `validate()` throws, the line carries `"result": null`; the Go side can return a partial Result alongside the error.

**Tracking:** landed-upstream in dnsdata-js `c0f3622`.

---

## UP-021

### OPKEY RDATA on the TLSA codec

**Go source:** `zone/opkey.go`, `types/opkey.go`.

**Why it matters.** `draft-shigeya-dns-opkey-00` defines OPKEY, an RR whose RDATA is TLSA RDATA restricted to usage 3 (DANE-EE), selector 1 (SPKI) and matching type 1 or 2 with a digest of the matching length. Until IANA allocates a type value, the records are published as a TLSA RRset (draft §4.1) and read from there (§4.3). Tools that publish, read or match these records need the restrictions and the matching rule in one place.

**API.**

```go
// types
const OPKEYMnemonic = "OPKEY"
var ErrOPKEYTypeUnallocated error
func OPKEYType() (uint16, error) // ErrOPKEYTypeUnallocated until allocated

// zone
const OPKEYUsageDANEEE, OPKEYSelectorSPKI, OPKEYMatchingSHA256, OPKEYMatchingSHA512 uint8 = 3, 1, 1, 2
type OPKEY struct { Usage, Selector, MatchingType uint8; CertificateAssociationData []byte }
func NewOPKEY(matchingType uint8, digest []byte) (OPKEY, error)       // strict, for writers
func NewOPKEYForSPKI(matchingType uint8, spkiDER []byte) (OPKEY, error)
func DecodeOPKEYRData(rdata []byte) (OPKEY, error)                   // any type number
func ParseOPKEY(value string) (OPKEY, error)                         // presentation or \# form
func OPKEYFromTLSA(rrs []*ResourceRecord) ([]OPKEY, error)           // transitional form
func (OPKEY) Check() error; func (OPKEY) Usable() bool
func (OPKEY) RData() []byte; func (OPKEY) String() string
var ErrOPKEYMatch error
func MatchOPKEYSPKI(spkiDER []byte, keys []OPKEY, supported ...uint8) (bool, error)
```

**Design decisions.**

- *Type value.* `0` is already `TypeInvalid` here (and "every type" to `Zone.Print`), so there is no exported `TypeOPKEY = 0`. The value is an unexported constant read through `OPKEYType()`, which fails until it is allocated; `StringToRRType`, `RRTypeToString` and `QTypeValidForRequest` consult the same constant, so allocation changes one line. Never a private-use value (draft §4.1).
- *Permissive decoding.* Any valid TLSA RDATA decodes (only fewer than three octets is an error). A reader must ignore an RR outside the restrictions, not fail on its RRset (draft §2.1); `Usable` / `Check` filter, and `Check` says why.
- *Shared codec.* Presentation input goes through `ParseTLSA`, wire output through `TLSA.WireBody`, presentation output through `wire.RDataToString(…, TypeTLSA, …)`. Presentation is numeric, as for TLSA; RFC 7218 mnemonics are neither emitted nor accepted.
- *Matching* (draft §6.2): discard unusable records; pick the strongest matching type (2 over 1) that the caller supports and a usable record carries; match the digest of the DER SPKI against usable records of that type only. No usable record is "no match", not an error. DNSSEC status is the caller's (draft §6.1).

**Tests.** `zone/opkey_test.go`, `types/opkey_test.go`: the draft §2.3 example and its §4.2 generic form round-trip; presentation in either hex case, split, and in parentheses through both zone readers; values outside the restrictions decode, are unusable, are rejected by `NewOPKEY`, and never match; matching with SHA-256 only, SHA-512 only, both (a key listed only by SHA-256 does not match when SHA-512 is selected), and a SHA-256-only caller; `OPKEYFromTLSA` over presentation, received and generic records; generic RDATA under a test-local `TYPE4242`; the `OPKEY` mnemonic fails in zone text while unallocated.

**dnsview (added after v0.12.0).** `-opkey` adds `"opkey":{"records":[{"value","usable","reason"?}],"error"?}` to a line whose validated answer is TLSA (or OPKEY once allocated): each record's OPKEY presentation, whether it is usable, and `Check`'s reason without the error-category prefix. `-type` defaults to TLSA under `-opkey`; NAME is the full owner name (no `_op` composition). A record shorter than three octets fails the RRset: `error` set, `records` empty, exit status 1. Without `-opkey` the line is unchanged. Tests sign a hierarchy with a TLSA RRset in `cmd/dnsview/opkey_test.go` (the shared `testdata/signed/` has none).

**TS migration notes.** Put `OPKEY` beside the TLSA handler and reuse its parser and encoder. `StringToRRType('OPKEY')` should throw a distinct error class while unallocated. SHA-256 / SHA-512 come from `node:crypto` (or WebCrypto `subtle.digest`, which makes matching async).

**Withdrawal of the RR type (A).** `draft-shigeya-dns-opkey-01` dropped the OPKEY RR: OPKEY RDATA is published only as a TLSA RRset. The entry is split:

- **(A) the RR type** — `types.OPKEYMnemonic`, `types.OPKEYType()`, `types.ErrOPKEYTypeUnallocated` and their branches in `StringToRRType`, `RRTypeToString` and `QTypeValidForRequest`. Withdrawn: removed from Go in v0.14.0 (`types/opkey.go` deleted). `StringToRRType("OPKEY")` now fails with plain `ErrUnknownRRType`, as for any unknown mnemonic, and so does `OPKEY` in zone text and `dnsview -type OPKEY`; `dnsview -opkey` reads TLSA answers only. The "Type value" design decision and the TS note on a distinct error class above no longer apply. dnsdata-js and dnsdata-rs are out of scope for (A): js never had it, rs removes its copy.
- **(B) OPKEY RDATA on TLSA** — `zone.OPKEY` and the functions above (`NewOPKEY`, `DecodeOPKEYRData`, `ParseOPKEY`, `OPKEYFromTLSA`, `MatchOPKEYSPKI`, …) and `dnsview -opkey`. Kept as is, names included. dnsdata-rs keeps its copy. dnsdata-js ports the constructors, the usable-record check and SPKI matching (`zone/opkey.ts`: `new_opkey`, `new_opkey_for_spki`, `opkey_check`, `opkey_usable`, `match_opkey_spki`, `OPKEYMatchError`), so it checks the shared key-matching vectors; it has no RDATA codec, `OPKEYFromTLSA` or `dnsview -opkey`.

**Tracking:** (A) withdrawn; (B) Go and dnsdata-rs, not ported to dnsdata-js.

---

## UP-022

### UDP retransmission in the auth client

**Go source:** `resolver/auth/udp.go`, `resolver/auth/client.go`.

**Why it matters.** The auth client sent one UDP datagram per server and waited 5s. With one server configured, a single lost datagram (request or reply) failed the query with `ErrAllServersFailed`. Stub resolvers and `dig` retransmit, so the loss is invisible there; it showed up downstream as roughly one failure in three thousand queries against a public resolver from a stable link. The TS client (`resolver/auth/client.ts`, `_query_udp`) has the same one-shot shape.

**API.**

```go
const DefaultTimeout = 2 * time.Second // was 5s; now per attempt
const DefaultUDPAttempts = 3
func WithTimeout(d time.Duration) Option // wait for one transport attempt
func WithUDPAttempts(n int) Option       // n < 1 is raised to 1
```

**Design decisions.**

- *Per-attempt timeout.* `WithTimeout` is the wait for one attempt (one UDP transmission and its reply, or one TCP exchange), as `timeout` / `attempts` in `resolv.conf` and `+timeout` / `+tries` in `dig`. A server is given up after `attempts × timeout`; the context deadline bounds the whole query and cuts an attempt short. 2s × 3 keeps the per-server worst case (6s) near the old 5s.
- *Same socket, same ID.* Retransmissions reuse the connected socket and the transaction ID, so a reply to an earlier transmission that arrives late is accepted (that is the common case of a slow, not lost, reply). A new ID would need a new socket or a set of outstanding IDs to get the same effect; `QueryRaw` also takes a prebuilt query whose ID is the caller's.
- *Stray datagrams.* A datagram shorter than a header or with another ID is skipped and the read continues until the attempt's deadline. When only such datagrams arrive, the timeout error is joined with the last rejection of each kind seen (`ErrIDMismatch`, `ErrResponseTooShort`) so the cause stays visible.
- *What ends a server early.* A non-timeout read or write error (for example ICMP port unreachable, surfaced as connection refused on a connected UDP socket) moves to the next server without retransmitting. Once the context is done, no further attempt or server is tried and the error wraps the context's error, on the UDP path and when the context ends during a dial or the TCP retry. Cancellation closes the socket to unblock the read.
- *No TCP after UDP timeouts.* TCP is used only on truncation, as before. A server that drops UDP usually drops TCP too, and the extra attempt would lengthen every failover.
- *DoT / DoH unchanged.* They run over TCP, which retransmits; one exchange per server stays.

**Tests.** `resolver/auth/client_retry_test.go`: a loopback UDP server that drops the first k datagrams — k < N succeeds on the same server with k+1 datagrams sent; k = N moves to the next server after exactly N; all lost gives up after at least N × timeout; the context deadline is honoured across retransmissions and failover (one datagram, error wraps `DeadlineExceeded`); cancel without a deadline returns promptly; retransmissions keep the ID; a late reply to the first transmission is accepted during the second attempt; stray datagrams are skipped; only stray datagrams reports `ErrIDMismatch` (also when a short datagram came after it); a deadline during the TCP retry wraps `DeadlineExceeded`; `WithUDPAttempts(0)` is one attempt; the default retransmits.

**TS migration notes.** In `_query_udp`, keep one `dgram` socket per server across attempts, resend the same bytes on each per-attempt timer, and keep listening on `'message'` (ignoring short or mismatched replies) until an answer, the attempt count, or the `AbortSignal`. Add `udp_attempts` beside `timeout_ms` in the client options, default 3, and lower `AUTH_DEFAULT_TIMEOUT_MS` to 2000 with the per-attempt meaning.

**Tracking:** landed-upstream: dnsdata-js `1b388be`, released in dnsdata-js v0.14.0. The port also changes the public `UdpConnection.recv` contract (an optional per-call timeout; the socket stays open after a timeout and keeps datagrams that arrive between calls), so a custom `Dialer` needs the same change; dnsdata-js's CHANGELOG says so.

---

## UP-023

### dnsview: choose the transport (`-transport udp|dot|doh`)

**Source:** dnsdata-rs `crates/dnsview/src/{args,lib}.rs` (tests `crates/dnsview/tests/run.rs`). In Go it would go into `cmd/dnsview/run.go` and its `run_test.go`; in dnsdata-js into `src/cli/dnsview.ts`.

**Why it matters.** dnsview validates against one server over plain DNS only, while the library has DoT (`resolver/dot`) and DoH (`resolver/doh`) clients. Checking what a DoT or DoH endpoint returns (for example a public resolver reached only over TLS, or a network that blocks port 53) needs a second tool today.

**Interface.**

    dnsview -server ADDR [-transport udp|dot|doh] [-type A,AAAA] [-anchors FILE] [-cd] [-opkey] [-timeout 10s] NAME...

- `-transport udp` (default): as now. UDP, TCP on truncation; `-server` is `ip` or `ip:port` (port 53).
- `-transport dot`: DNS over TLS; `-server` is `host` or `host:port` (port 853, a bare IPv6 address is bracketed). The certificate must match the host, as the DoT client does by default.
- `-transport doh`: DNS over HTTPS; `-server` is an `https://` URL, used as the only provider.
- The line's `"server"` is the server as normalised for its transport (`ip:port`, `host:port`, or the URL as given).
- Usage errors (exit 2): `-transport must be udp, dot or doh, got "X"`; `-transport doh needs an https:// URL as -server, got "X"`. Checked after `-server` and NAME are present, before `-timeout`.
- `-cd` sets the CD bit for every transport. `-timeout` bounds each validation as now.

**Design decisions.**

- *One server, one transport.* dnsview stays a single-server tool: no provider list, no failover across transports. DoH takes the one URL given.
- *No flag, no change.* Without `-transport` the arguments, lines and exit codes are exactly as before.
- *No trust-store flags.* DoT and DoH use the system roots. A private CA can be added later if needed.

**Tests.** The transport and the normalised server reach the resolver factory (udp, dot with a name, a bare IPv6 address and an explicit port, doh); an unknown transport, doh with an address and doh with an `http://` URL are usage errors; the signed-vector run over loopback UDP goes through the command's own factory with no `-transport`.

**Port notes.** Go: `cmd/dnsview` builds its resolver from `resolver/auth` only; add the flag, normalise `-server` per transport, and build a `resolver/dot` or `resolver/doh` client for the other two (DoH with the URL as its one provider). dnsdata-js: the same in `src/cli/dnsview.ts`, whose `run()` already takes the transport through an injectable factory for its tests.

**Tracking:** landed in dnsdata-rs `65eafd1`; in dnsdata-go (`cmd/dnsview/run.go`, tests in `run_test.go`) and dnsdata-js (`src/cli/dnsview.ts`, `net_resolver`; tests in `tests/cli/dnsview.spec.ts`) on `main` for 0.20.0, with the same arguments, server normalisation, usage errors and lines.

---

## UP-024

### Wildcard mark on alias hops (`AliasStep.Wildcard`)

**Source:** `verifier/wildcard.go::provenWildcard`, `verifier/alias.go::{tryCNAME,tryDNAME}`, `verifier/result.go::AliasStep`; dnsdata-js `src/verifier/{wildcard,alias,result}.ts`; dnsdata-rs `crates/dnsdata/src/verifier/{wildcard,alias,result}.rs`.

**Why it matters.** `Result.Wildcard` describes only the terminal answer. When the CNAME at the query name is itself synthesised from a wildcard (`*.example. CNAME target.`, RFC 4592 §3.3.3) and the target's answer is an ordinary RRset, nothing in the `Result` said so, so a consumer could not compare that hop's wildcard with an expected one. And the hop was followed as Secure without the next-closer proof that RFC 4035 §5.3.4 requires of any synthesised RRset, which the terminal answer has always needed: a signed wildcard CNAME could be replayed for a name that has records of its own.

**API.**

```go
type AliasStep struct {
    // … Type, From, Target, Zone, Verdict as before
    Wildcard *WildcardInfo `json:"wildcard,omitempty"`
}
```

dnsdata-js: `AliasStep.wildcard?: WildcardInfo`. dnsdata-rs: `AliasStep::wildcard: Option<WildcardInfo>` (serialised only when set). The JSON key is `wildcard`, after `verdict`, in all three.

**Design decisions.**

- *`WildcardInfo`, not a bool.* The hop carries the same `{source, closestEncloser, nextCloser, proofReason}` as `Result.Wildcard`: a consumer that checks the terminal wildcard checks a hop's the same way, and the proof that made the hop Secure is reported with it. A bool would drop the wildcard owner, which is what a comparison needs.
- *One mechanism.* `provenWildcard` (detection from the RRSIG labels field, then an NSEC or NSEC3 covering the next closer name) is shared by the terminal answer and by each alias record, CNAME and DNAME alike. The terminal behaviour and messages are unchanged.
- *Missing proof.* A synthesised alias record without the proof makes the hop Bogus with `CodeWildcardProofMissing`, at the zone, with the same reason text as for a terminal answer; the hop is not followed and not listed in `Aliases`. Before, such a CNAME was followed as Secure.
- *`Result.Wildcard` unchanged.* It still describes the terminal answer only; a chain where both the CNAME and the answer are synthesised sets both.

**Tests.** Shared vectors (`testdata/signed/`): `example.test.` gains `*.wc CNAME www.example.test.` and `*.wcw CNAME y.wild.example.test.`; `cases.json` gains `x.wc.example.test./A` (the hop is synthesised, the answer is not) and `x.wcw.example.test./A` (both are), and two optional keys checked by all three: `wildcard` (the source of `Result.Wildcard`, `""` for none) and `aliasWildcards` (the source of each hop's, in order). `resolver/memory`: the alias leaf's wildcard CNAME carries its mark and the DNAME hop none; the same leaf without NSEC records is Bogus with `wildcard-proof-missing` and no alias; the hierarchy verdicts include the two names (Insecure under NSEC3 opt-out, as the wildcard answer). dnsdata-rs's Go-generated `Result` JSON golden includes both names, and the NSEC-less and NSEC3-less shapes give `wildcard-proof-missing` for them.

**Tracking:** landed in dnsdata-go, dnsdata-js and dnsdata-rs `main` together.

---

## UP-025

### Negative-caching TTL and alias TTLs in the `Result`

**Source:** `verifier/negative_soa.go`, `verifier/chain.go::resolveLeaf`, `verifier/alias.go::{tryCNAME,tryDNAME}`, `verifier/result.go::{Result,NegativeSOA,AliasStep}`, `resolver/memory/answer.go`; dnsdata-js `src/verifier/{negative_soa,chain,alias,result}.ts`, `src/resolver/memory/answer.ts`; dnsdata-rs `crates/dnsdata/src/verifier/{negative_soa,chain,alias,result}.rs`, `crates/dnsdata/src/resolver/memory/answer.rs`.

**Why it matters.** A caller that shows or caches what was validated needs to know for how long it holds. For a positive answer the TTL is in `Answer.Records`. For a secure negative answer (NODATA, NXDOMAIN) it is set by the SOA in the authority section (RFC 2308 §5: the smaller of the SOA's TTL and its MINIMUM field), and the `Result` had nothing of it. For an answer reached through CNAME / DNAME hops, each alias record has its own TTL, also missing.

**API.**

```go
type Result struct {
    // … NegativeReason as before
    NegativeSOA *NegativeSOA `json:"negativeSoa,omitempty"`
    // … BogusAt and the rest as before
}

type NegativeSOA struct {
    Zone        string `json:"zone"`
    TTL         uint32 `json:"ttl"`
    Minimum     uint32 `json:"minimum"`
    NegativeTTL uint32 `json:"negativeTtl"`
}

type AliasStep struct {
    // … Type, From, Target, Zone as before
    TTL uint32 `json:"ttl"`
    // … Verdict, Wildcard as before
}
```

dnsdata-js: `Result.negativeSoa?: NegativeSOA`, `AliasStep.ttl: number`. dnsdata-rs: `ValidationResult::negative_soa: Option<NegativeSoa>` (serialised only when set), `AliasStep::ttl: u32`. The JSON keys are the same in all three: `negativeSoa` after `negativeReason`, `ttl` after `zone`.

**Design decisions.**

- *Both the raw values and the derived one.* `TTL` and `Minimum` are what the SOA said; `NegativeTTL` is `min(TTL, Minimum)`, so callers need not repeat RFC 2308 §5 and the three implementations agree on it.
- *Only a verified SOA.* The SOA must be at the apex of the zone that gave the negative answer (after alias hops, the terminal zone) and one of its RRSIGs must verify under that zone's keys, as the NSEC / NSEC3 of the proof must. Otherwise `NegativeSOA` is nil.
- *The verdict does not depend on it.* The denial proof (RFC 4035 §5.4) does not include the SOA, so an answer without one, or with one that does not verify, keeps its `SecureNoData` / `SecureNXDomain` verdict. The SOA's RRSIG checks are not added to `ZoneStep.Signatures`, which lists the descent and the positive RRsets.
- *Set only on a secure negative verdict.* A negative hop behind an Insecure or Bogus alias hop combines to that verdict, and the SOA is dropped, as `Answer` is outside `Secure`.
- *TTLs as received.* Like `AnswerRecord.TTL`, neither TTL is capped at the RRSIG's original TTL. Should an RRset hold records with different TTLs, the smallest is reported.
- *DNAME.* A DNAME hop's `TTL` is the DNAME's, not that of the CNAME synthesised from it (they are normally equal).
- *`resolver/memory`.* Its NODATA and NXDOMAIN answers now carry the apex SOA and its RRSIGs, as the authority section of a signed negative answer does (RFC 4035 §3.1.3); before, they carried only the proof.

**Tests.** Unit tests in all three: MINIMUM below the SOA TTL and the reverse, a CNAME before the NODATA (the terminal zone's SOA and the hop's TTL), no SOA and an SOA whose RRSIG does not verify (nil, verdict unchanged), a positive answer carrying a signed SOA (nil), per-hop CNAME TTLs and a DNAME's TTL. Shared vectors (`testdata/signed/cases.json`, zone files unchanged): the optional keys `negativeSoa` and `aliasTtls`, checked by all three, on the negative and alias cases, and a new case for the empty non-terminal `wild.example.test./A` (NODATA); Go checks that `cases.json` is what `-update` writes. dnsdata-rs's Go-generated `Result` JSON golden includes both fields.

**Tracking:** landed in dnsdata-go, dnsdata-js and dnsdata-rs `main` together.

---

## UP-026

### Zone cuts from RRSIG signer names (`CutBySigner`, opt-in)

**Source:** `verifier/cut.go`, `verifier/chain.go::{Validate,validateOneHop,resolveLeaf,fetchRecords,applyRecords}`, `verifier/result.go` (the call's lookup memo), `verifier/events.go::StepCutFallback`, `cmd/dnsview/run.go`; dnsdata-js `src/verifier/{cut,chain,events,verifier}.ts`, `src/cli/dnsview.ts`; dnsdata-rs `crates/dnsdata/src/verifier/{cut,chain,events,verifier}.rs`, `crates/dnsview/`.

**Why it matters.** The verifier finds the zone cuts by asking for the DS of every name from the top label down to the query name (`www.example.com.` → `com.`, `example.com.`, `www.example.com.`). At a name that is not a cut the answer is a NODATA, which a recursive resolver keeps only for the negative-caching TTL (RFC 2308 §5). When the authoritative servers are unreachable for longer than that, the walk fails at a name that is not a cut (`ErrResolver`, Indeterminate) even though every DNSKEY, DS and the answer itself are still cached. A validator needs the DNSKEY of each zone and the DS of each delegation only (RFC 4035 §5); the label walk asks for more because it was the simple way to find the cuts, not for safety.

**API.**

```go
type CutDiscovery int

const (
    CutByLabel  CutDiscovery = iota // default: as before
    CutBySigner
)

func WithCutDiscovery(m CutDiscovery) Option

const StepCutFallback = "cut-fallback" // StepEvent.Kind

const (
    CutFallbackUnsigned          = "unsigned"
    CutFallbackSignerMismatch    = "signer-mismatch"
    CutFallbackSignerNotAncestor = "signer-not-ancestor"
    CutFallbackDSChain           = "ds-chain"
    CutFallbackDepth             = "depth"
)
```

dnsdata-js: `VerifierOptions.cutDiscovery?: 'label' | 'signer'` (default `'label'`), step kind `'cut-fallback'`. dnsdata-rs: builder `.cut_discovery(CutDiscovery::Signer)`, `CutDiscovery` `#[non_exhaustive]` with `Label` (default) and `Signer`, `StepKind::CutFallback`. `dnsview -cut-discovery label|signer` in all three.

**How it works.** With `CutBySigner` the verifier first asks for the answer to (qname, qtype) and takes the zone that signed it from the signer name of its RRSIGs. It then climbs: the signer of the DS RRset of that zone is the parent zone, and so on up to the root. The DS is asked for at the zone cuts only. The names found are only where to look: nothing is trusted until the chain is verified from the root down, as with `CutByLabel`, through those names. A Secure verdict needs the same DS / DNSKEY / RRSIG checks as before; a delegation cannot be skipped, since the answer must verify under the keys of the zone named by its signer, and those keys must be reached through verified DS records.

**Design decisions.**

- *An enum, not a bool.* When the default changes to `CutBySigner` (in a later release, once consumers have tried it) callers can still name the label walk.
- *Which RRSIG gives the signer.* Over the qtype RRset at qname; else over a CNAME at qname; else over a DNAME at a proper ancestor of qname (the synthesised CNAME has none); else, for a negative answer, over the SOA whose owner is its signer. RRSIGs over other owners' records (such as the target RRset a recursive resolver adds after an alias) are not looked at.
- *Negative answers use it too, through the SOA only.* A NODATA / NXDOMAIN takes its signer from the RRSIG over the SOA, not from those over the NSEC / NSEC3 records. A referral (an authoritative parent answering for a name under an insecure delegation) carries the parent's NSEC and its RRSIG and no SOA: taking the NSEC's signer would end the climb at the parent, above the cut, and the name below the cut could be denied with the parent's NSEC. With no SOA the answer counts as unsigned and the walk falls back.
- *Fallback.* The label walk is used, and one `cut-fallback` event (Zone = qname, Detail = the reason) is emitted, when the answer carries no usable RRSIG (`unsigned`: it may lie below an insecure delegation, which only the label walk can locate and prove), its RRSIGs name more than one signer (`signer-mismatch`), the signer is neither qname nor one of its ancestors (`signer-not-ancestor`), a DS RRset on the climb is missing, unsigned, signed by more than one zone or by a zone that is not a proper ancestor of its owner (`ds-chain`), or the climb takes more steps than qname has labels (`depth`). After a fallback the `Result` is the label walk's. A resolver error or an RCODE other than NOERROR / NXDOMAIN on the answer is returned as before, not a fallback.
- *A memo for the call.* The lookups made while climbing are kept for the rest of the `Validate` call and not asked for again when the chain is verified (or after a fallback). A memo hit emits no `query` event. The memo is not a `Cache`: it lives for one call, and a `WithCache` cache is filled and read as before.
- *Opt-Out below the signer's zone.* The label walk asks for the DS at the names between the signer's zone and qname and may find there an NSEC3 Opt-Out span covering one of them, which makes the verdict Insecure (`opt-out`, RFC 5155 §9.2). `CutBySigner` does not ask for those DS, so right after reading the answer it applies the same no-DS test to each of those names, from the top down, against the denial records the answer carried. No query is added. An Opt-Out span covering such a name gives the same Insecure verdict as the label walk.
- *Alias hops.* Each CNAME / DNAME hop finds its own cuts; the memo is shared across the hops of the call.
- *The verdict and `Chain` are the same, `Evidence` mostly a subset.* When the signer walk completes, the verdict, the reason fields and `Result.Chain` equal the label walk's, but for a query of type DS at a signed delegation (Secure; the label walk says Bogus) and one of type RRSIG or `*` that a wildcard CNAME in an Opt-Out span answers (Bogus or Indeterminate; the label walk says Insecure). `Result.Evidence` lacks the denial records (NSEC / NSEC3 and their RRSIGs) of the DS queries at names that are not cuts. One exception: when the Opt-Out test above makes a hop Insecure, the Evidence holds the answer and its RRSIGs, which the label walk stops before asking for, so it is then not a subset.
- *Events.* No other step kind changes. `zone` events still come once per zone from the root down; the order of the `query` events changes (the answer first, then the DS from the bottom up) and there are fewer of them.

**Tests.** In all three, over the signed hierarchy in `resolver/memory` with NSEC, NSEC3, NSEC3 with salt and NSEC3 Opt-Out: for every shared verdict case, both walks give the same `Result` apart from `Evidence`, the signer walk's `Evidence` is a subset of the label walk's apart from the qname's records, each lookup is made once and the signer walk makes at most one lookup more; for `www.example.test./A` the DS is asked for at `example.test.` and `test.` only, from the bottom up; signed answers do not fall back; a resolver rewriting RRSIGs drives `signer-not-ancestor`, `signer-mismatch` and `ds-chain` (two ways); `www.insecure.test.` falls back as `unsigned`. `dnsview` tests the flag. dnsdata-rs's Go-generated golden includes `CutBySigner` Results. No shared vector changes.

**Tracking:** landed in dnsdata-go, dnsdata-js and dnsdata-rs `main` together.

---

## UP-027

### Signatures that verified, remembered across `Validate` calls (`VerifiedSignatures`, opt-in)

**Source:** `dnssec/verified_signatures.go`, `dnssec/sigcheck.go`, `dnssec/zone.go::SetVerifiedSignatures`, `verifier/verifier.go::WithVerifiedSignatures`, `verifier/chain.go::newZone`; dnsdata-js `src/dnssec/{verified_signatures,sigcheck,dnssec_zone}.ts`, `src/verifier/{verifier,chain}.ts`; dnsdata-rs `crates/dnsdata/src/dnssec/{verified_signatures,sigcheck,zone}.rs`, `crates/dnsdata/src/verifier/verifier.rs`.

**Why it matters.** A program that validates a number of names one after another walks each chain from the root. A `Cache` saves the queries, but the signatures of the root, the top-level domains and the zones the names share were computed again for every name, and the public-key computation is most of the time a validation takes.

**API.**

```go
sigs := dnssec.NewVerifiedSignatures() // for one set of names; dropped after it
v, err := verifier.NewVerifier(verifier.WithResolver(r), verifier.WithCache(cache),
    verifier.WithVerifiedSignatures(sigs))
```

`(*VerifiedSignatures).Len()`, and `(*Zone).SetVerifiedSignatures` for a `dnssec.Zone` used without a verifier. dnsdata-js: `new VerifiedSignatures()`, `.size`, `VerifierOptions.verifiedSignatures`, `DNSSecZone.set_verified_signatures`. dnsdata-rs: `dnssec::VerifiedSignatures::new()`, `len()`, `is_empty()`, `VerifierBuilder::verified_signatures(Arc<VerifiedSignatures>)`. Not in the browser bindings, which have no cache option either.

**How it works.** The one place that calls `DNSKey.Verify` for an RRSIG first looks for the signature in the set, and adds it when it verified. The entry is a SHA-256 digest of all that `Verify` reads: the algorithm, the public key, the digest of the signed data (RFC 4034 §3.1.8.1) and the signature, each of a fixed size or with its length before it. What is held is a fact that depends on neither the time, the zone nor the trust anchors.

**Design decisions.**

- *Below every other check.* The validity window, the signer and the owner name, the key tag, flags and protocol, the match of the keys with the DS records or trust anchors, and the count toward the limit on signature checks (UF-027) come before that place, and are made each time. No `Result` depends on what was validated before.
- *Signatures that verified only.* One that did not verify, or could not be checked, is computed again, so that its status and error stay the same.
- *A largest number, 4,096, without eviction.* A few hundred are enough for some hundred names, and the signatures of the root and the top-level domains come first. When it is full, which one zone with many signatures can cause, the others are computed each time.
- *A largest size.* A signature of more than 512 octets, or one under a public key of more than 1,027, is not looked up or remembered but computed as without the set. RSA has the largest: a signature is as long as the modulus, and a key is up to 3 octets for the length of the exponent, the exponent and the modulus, both of up to 4096 bits (RFC 3110 §2, RFC 5702 §2). ECDSA (RFC 6605) and EdDSA (RFC 8080) have at most 114 octets. Without these limits a server could have a signature of 60,000 octets hashed again for each of thousands of keys that are rejected at once otherwise. The outcome is the same on both sides of them.
- *A concrete type, not an interface.* An implementation of the caller's own could answer that anything verified. For the same reason there is no way to add, export or import entries, and nothing in a `Result` or a step event tells whether a signature was found.
- *dnsdata-js: keys of a class of the caller's own.* A registry can give DNSKEY handlers of a class derived from `DNSKey`, whose computation may be another one. Such keys do not use the set. In Go and Rust the type of the keys is concrete and its computation cannot be replaced.

**Tests.** In all three: every bit of the key, the data and the signature, and every algorithm, makes another entry; failures are not remembered; both largest numbers at the limit and one above; the window, the signer, the flags, the mode, the DS and the trust anchor are checked with the signature held; every verdict case over NSEC, NSEC3 and Opt-Out, with each record of the answers left out or changed, gives the same `Result` with one set used throughout; the cases of the limit on signature checks, with the signatures remembered; use from several goroutines or threads. No shared vector changes.

**Tracking:** landed in dnsdata-go, dnsdata-js and dnsdata-rs v0.23.0.

---

## UP-028

### P-256 signatures checked by `ring`, on request (dnsdata-rs only)

**Source:** dnsdata-rs `crates/dnsdata/src/dnssec/p256_verify.rs`, the `p256-ring` feature of `dnsdata`, `dnsdata-net` and `dnsview`.

**Why it matters.** Most of the time of a validation is the public-key computation, and most signed zones use P-256 (algorithm 13). The `p256` crate, which is pure Rust, took 371 µs for a signature in the `release` profile and 194 µs in the new `release-fast`; `ring`, which has assembly, takes 47 µs and 46 µs (M1 Ultra).

**API.** None but the feature, which is off by default. It has no effect on `wasm32`, where `ring` is not even a dependency, nor on signing and the other algorithms. Cargo unites the features of one build: when any crate in it turns the feature on, it is on for all.

**The outcome is the same.** CI runs every test with and without the feature, and a test compares the two on values out of range (0, 1, the order, the prime, all ones), a key that is not on the curve, and signatures with one bit changed.

**Go and dnsdata-js.** Nothing to do: the standard library of Go has assembly for P-256, and dnsdata-js uses the `crypto` module of Node, which is OpenSSL.

**Tracking:** landed in dnsdata-rs v0.25.0.

---

## Procedure for new entries

When a new deviation **from existing TS behaviour** is introduced:

1. Append a new `UF-NNN` section to this file (numerically continuous).
2. Add a row to the "UF (feedback / fixes)" summary table.
3. From the Go source / test that embodies the deviation, reference the ID
   (`// UPSTREAM_FEEDBACK.md UF-NNN`).
4. As the item progresses to `filed` / `fixed-upstream`, update the table.

When **new functionality** is shipped in Go that TS should also gain:

1. Append a new `UP-NNN` section to this file (numerically continuous).
2. Add a row to the "UP (proposals / port-back)" summary table.
3. Cover, at minimum: the API surface (Go function signatures + types), the
   design decisions and why, and TS-specific migration notes (e.g. Promise vs
   context.Context, available crypto APIs, parsing layer).
4. As the TS port progresses, move the entry through `proposed → in-progress →
   landed-upstream` and link the dnsdata-js PR in the entry body.

For the opposite direction (TS → Go requirements), see `DESIGN.md §4`.
