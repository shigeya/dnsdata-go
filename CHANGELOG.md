# Changelog

All notable changes to dnsdata-go are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project adheres to [Semantic Versioning](https://semver.org/).

## [0.25.1] — 2026-12-31

Released together with dnsdata-js and dnsdata-rs 0.25.1. It is about records in
presentation form that the three did not read alike. **One kind of record is an error that was taken: a
CSYNC record with a type that is not known, which was written without that type.
Look for it in your zones before you upgrade.**
The validation of answers is that of 0.25.0. It is no security release.

### Changed: look at this before you upgrade

- **A type that is not known in a CSYNC record is an error, and no longer left
  out without a word** (UF-076). `CSYNC 1 0 A NOSUCH` was written as a record for
  A only, and `CSYNC 1 0 a ns`, in lowercase, as one for no type at all: a parent
  that acts on it copies less than the zone says.
  - **What to write:** the types in uppercase, and one that this library does not
    know as `TYPEnnnnn` (RFC 3597), also when it has a mnemonic: `TYPE36` for `KX`.
  - `ParseCSYNC` returns `ErrPresentationFormat`. `ReadString` still reads the zone,
    but the `Handler` of the record is nil and its `WireBody` an `ErrRDataFormat`,
    so **signing the zone, `RecordsCanonical` and `PrintCanonical` return an error
    for the whole zone**. To find the record, read the zone with
    `ReadStringStrict`, which has refused it since 0.25.0 and gives the line.
  - Received records and their validation are not concerned.

### Fixed

- `ReadStringStrict` reads a NAPTR record in parentheses over several lines in a
  file with CR LF; it was refused (UF-077).

## [0.25.0] — 2026-12-31

Released together with dnsdata-js and dnsdata-rs 0.25.0. The three read and write the text of
records in the same way, use DoH in the same way, and look at more of what RFC
4034 and RFC 4035 have on the records of a proof. It is no security release: no
false answer was Secure. **Two changes give another value without an error, the
first two below: look for them in your code and zones before you upgrade.**
Some input is refused that was not, hence a minor release.

### Changed: look at these before you upgrade

- **The numbers of `dnssec.SigStatus` are others** (UF-060). `SigInvalid` is 0
  and `SigVerified` the last, so that a status nobody has set does not read as
  verified. Code that uses the names need only be compiled again. **Code that
  keeps or compares the numbers must be changed, and the compiler does not
  point to it.** The strings, which the JSON of a Result has, are the same.
- **The value of a numbered SvcParamKey is text, no longer hexadecimal**
  (UF-058), as RFC 9460 §2.1 has it. **`key667=ab` in a zone was the octet 0xab
  and is now the two octets of `ab`, without an error.** Write `key667=\171`
  for the former, and expect text when you read such a value of a received SVCB
  or HTTPS record. Keys with a name (`alpn`, `port`, `ech`, …) and the
  validation of answers are not concerned.
- `RecordsCanonical` and `PrintCanonical` return an error for a record of a
  type without an encoder whose RDATA is known only as text; two of them were
  taken for one (UF-059). Register the handlers of the types
  (`RegisterHandlers`), or write the RDATA in generic form (`\#`).
- Text that a record or a name cannot hold is an error, where it was changed or
  cut before: a number above the largest of its field in MX, SOA, SRV and CAA
  records and in a TTL (UF-049), a name with an empty label (`a..b.`) or a
  character outside ASCII and a CAA tag with one (UF-051), an IPv4-mapped IPv6
  address in an A record or an `ipv4hint` (UF-052), and `nan`, `inf`, exponents
  and sizes above 90,000,000.00 m in a LOC record (UF-050). `Validate` returns
  `ErrInvalidQName` for such a name, and for one of more than 255 octets,
  before any query. `NewResourceRecord` refuses a type or class above 65535.
  `ReadStringStrict` refuses an unknown type in the type list of an NSEC, NSEC3
  or CSYNC record (UF-061).

### Changed: validation

No answer that was not validated before is Secure now, but for a signature
whose period includes the year 2106. Some records that a zone should not have
are not used any more.

- Only records of class IN are used (UF-069). **A resolver of your own that
  does not set the class of its records has to set it (1).** `FindRRSIGs` does
  not return an RRSIG of another class than the RRset.
- The times of a signature are compared as serial numbers (UF-070, RFC 4034
  §3.1.5). One that expires more than 2^31 seconds (68 years) from now is
  Bogus, `sig-expired`.
- `ttl` and `negativeTtl` in the JSON of a Result can be smaller: the TTL of
  the RRSIG limits them as well (UF-071, RFC 4035 §5.3.3).
- An NSEC3 whose owner or next hash is malformed takes no part in a proof, and
  a delegation with a CNAME is not proven to have no DS. `ProvesNoDS` returns
  false when CNAME is listed (UF-072).
- Where a zone has signed NSEC or NSEC3 records that contradict each other, the
  outcome is the same in every run (UF-073).
- The bits of NSEC and RRSIG in an NSEC are not looked at (UF-074, RFC 4035
  §5.4): `ProvesNoData` of an NSEC returns false for both types.

### Fixed

- The Content-Type of a DoH response is compared as a media type: in any case,
  and as a whole (UF-046).
- `[::1]` without a port is a server address for the auth and DoT clients
  (UF-055).
- `ReadString` reads CR LF line ends without the CR (UF-047), and relative
  names under `$ORIGIN .` (UF-053).
- An escaped comma in an `alpn` value is read (UF-058).
- The value of a LOC record out of range does not depend on the architecture
  (UF-050).
- A received CAA record with a tag that is not plain text is presented in
  generic form, which reads back (UF-051).
- `$ORIGIN` and the `-type` of `dnsview` take ASCII letters only (UF-062).

## [0.24.0] — 2026-12-29

A security release, together with dnsdata-js and dnsdata-rs: a key that its
zone has revoked was still used to verify the zone's data. **Every earlier version is affected;
please upgrade.** The security advisory of this repository describes who is
affected and how. Some answers get a different verdict (see Security and
Fixed), hence a minor release.

### Security

- **A revoked DNSKEY is not used** (UF-041): a key with the REVOKE flag
  verifies no signature (RFC 5011 §2.1). Affects every version through
  v0.23.0.
- **`verifier.WithClock(nil)` is the system clock** (UF-042). It turned the
  check of the validity period of signatures off. Affects v0.7.0 through
  v0.23.0.
- **A DS RRset expanded from a wildcard needs its proof** (UF-043), as every
  other RRset does (RFC 4035 §5.3.4). Only a zone with a DS at a wildcard is
  concerned. Affects every version through v0.23.0.

### Fixed

- A signature over RP, NAPTR, AFSDB and other types without a decoder
  verifies when a name in the RDATA has uppercase letters (UF-036).
- An AAAA record with an IPv4-mapped address is presented as an IPv6 address
  and read back (UF-037).
- The algorithm of a DNSKEY, RRSIG or DS given as text may be its mnemonic
  (UF-038).
- The time `Zone.ReadString` and `Zone.ReadStringStrict` take grows with the
  length of a large zone text, and no faster (UF-044).

### Changed

- `evidence` in the JSON of a Result always has `dnskeys`, `dses` and
  `rrsigs`, `{}` without records (UF-040).

## [0.23.0] — 2026-12-28

### Added

- **Signatures that verified can be remembered across `Validate` calls**
  (UP-027), for validating a number of names one after another. Each chain is
  walked from the root, so the signatures of the root and the top-level
  domains were computed again for every name. Create a
  `dnssec.VerifiedSignatures`, give it to the verifiers with
  `verifier.WithVerifiedSignatures` (or to a `dnssec.Zone` with
  `SetVerifiedSignatures`), and drop it when the names are done. The
  public-key computation for a signature it holds is skipped, and nothing
  else: validity windows, signers, keys and DS records are checked each time,
  and the signature counts toward the limit on signature checks. A `Result`
  is therefore the same with and without it, whatever was validated before.
  It holds signatures that verified only, at most 4,096. One of more than 512
  octets, or by a key of more than 1,027, the most that DNSSEC allows, is
  computed each time, with the same outcome. Without the option nothing
  changes.

## [0.22.0] — 2026-12-27

A security release, together with dnsdata-js and dnsdata-rs: DNS responses
made for the purpose could keep a CPU busy for seconds, or for minutes, in one
validation. No false verdict came from it. **Every version from v0.2.0 on is
affected; please upgrade.** The security advisory of this repository describes
who is affected and how. Some answers get a different verdict (see Security,
Fixed and Changed), hence a minor release.

### Security

- **The NSEC3 records of a response could keep a CPU busy for seconds or
  more** (UF-026). Before a signature was checked, the verifier hashed every
  ancestor of the name for each of them, up to 65,535 times over. Two limits
  now apply. An NSEC3 with more than 50 iterations is not used in a proof (RFC
  9276 §3.2; zones should use 0): in a zone with more, a denial or a wildcard
  answer is Indeterminate or Bogus, and so is an answer from an unsigned zone
  delegated from it; other signed answers stay Secure. And one `Validate`
  computes at most 3,000 NSEC3 hashes, more than the answers of signed zones
  need; past that it uses no NSEC3 in a proof, with the same outcomes. Affects
  v0.2.0 through v0.21.0.
- **The keys and signatures of a zone could keep a CPU busy for minutes**
  (UF-027). Key tags are not unique, and every signature was checked under
  every key with its tag, again for each step of the walk. One `Validate` now
  makes at most 3,000 signature checks, more than the answers of signed zones
  need; past that the verdict is Bogus, with the new reason code
  `sig-check-limit` (`CodeSigCheckLimit`). A signature over the same RRset
  under the same keys is checked once, and a check counts once for each 64 KiB
  of the RRset. What a signed RRset has beyond 64 KiB counts in every answer
  it is looked at in, also when no check is left to make. An RSA key of more
  than 4096 bits, the most DNSSEC allows, verifies no signature. Affects
  v0.9.1 through v0.21.0.
- **The records of earlier answers could keep a CPU busy for seconds**
  (UF-032). The verifier asks for a DS record at each label of a name. It kept
  the records of all these answers together, and looked at all of them again
  after each answer. Each answer is now judged by itself, which also corrects
  some verdicts (see Fixed and Changed). Affects v0.2.2 through v0.21.0.

### Fixed

- A DNS response with the TC (truncated) flag set, which may lack records,
  was used as if it were complete, except over UDP. A signed domain could be
  Bogus or Indeterminate, and so could an unsigned one, where only the
  answer was cut short; with a cache the truncated answer stayed in it. Such
  a response is now an error: `Validate` returns `ErrResolver`, and nothing
  is cached (UF-024). No truncated response was found to give a false Secure
  verdict.
- A DNSKEY that must not sign zone data was accepted: one without the Zone
  Key flag, or with a protocol other than 3 (RFC 4034 §2.1.1 and §2.1.2,
  RFC 4035 §5.3.1). Such a key now verifies no RRSIG: `Zone.CheckRRSIG`
  reports `SigNoMatchingKey`, and data signed with it alone is Bogus
  (`no-matching-key`) (UF-025). Only a key in a DNSKEY RRset that itself
  verified was affected, so this could not be used without the zone's keys.
- The answers of one zone were joined before they were judged (UF-032). With
  a server that gives an RRset other data or signatures in the next answer,
  as one that signs when it is asked does, the joined RRset had no valid
  signature: a type that does not exist at a name was Indeterminate, an alias
  whose target changes Bogus, and a negative answer had no `NegativeSOA`.
  Each answer is now judged by itself.
- A name whose top-level domain does not exist was Indeterminate although the
  root zone, signed with NSEC, denies it. It is SecureNXDomain (UF-028).
- A query of type DS at a signed delegation was Bogus (`no-rrsig`) with
  `CutByLabel`, the default. It is Secure: the DS is data of the parent zone
  (RFC 4035 §2.4) (UF-029).
- A query of type RRSIG answered with RRSIGs was Bogus. An RRSIG is not
  signed itself (RFC 4035 §2.2), so the verdict is Indeterminate (UF-030).
- A DS with a SHA-1 digest is ignored where the delegation has one with a
  SHA-256 digest and a supported algorithm (RFC 4509 §3) (UF-031). A zone
  whose keys match the SHA-1 one only is Bogus (`ds-mismatch`).
- White space in the digest of a trust anchor, which RFC 4034 §5.3 allows,
  made the anchor unreadable, and it was left out without a word: the verdict
  was Bogus (`trust-anchor-mismatch`). It is now read, and so are line ends
  within the digest of a DS, the key of a DNSKEY and the signature of an RRSIG
  given as text; spaces and tabs already were (UF-034). When no trust anchor
  matches, `BogusReason` names those whose digest is empty or not
  hexadecimal.
- In records given as text, some letters outside ASCII were read as ASCII ones:
  U+0131 and U+017F as "I" and "S" in the hashes of an NSEC3, and U+212A and
  U+0130 as "k" and "i" in the names of SvcParamKeys (UF-035). Such a record is
  now malformed. No forged data could be made to verify that way, and records
  read off the wire do not have these letters.
- Documentation: `SigCheck` said that a KSK's RRSIG over the DNSKEY RRset
  counts as verified once the KSK matches its DS. Since v0.9.1 its signature
  has to verify as well. The descriptions of `Result.Verdict` (six values)
  and `ErrVerifier` are brought up to date.

### Changed

- The DoH and DoT clients, and the auth client over TCP, take a response
  with the TC flag set as a failure of that server and try the next one. So
  `Query` and `QueryRaw`, which return the response as received, no longer
  return one with the flag set (over UDP they never did); when every server
  truncates, the error wraps the new `ErrTruncated` of the package
  (`resolver/doh`, `resolver/dot`, `resolver/auth`). A truncated UDP reply is
  retried over TCP as before.
- **An answer that lacks some of its proof can get another verdict**
  (UF-032). A proof is taken from the answer to the query alone; what is
  missing there is no longer made up for by the answers to the DS queries
  before it. DNSSEC has every server send the whole proof (RFC 4035 §3.1,
  RFC 5155 §7.2), but behind a server or a forwarder that leaves out NSEC or
  NSEC3 records or their RRSIGs, a negative or a wildcard answer that was
  Secure or Insecure can now be Indeterminate or Bogus. If you see that after
  the upgrade, ask the zone's own servers or another resolver.
- A query that does not follow a CNAME, such as one of type RRSIG, `*` or
  AXFR, for a name that a wildcard CNAME in an Opt-Out span answers is
  Indeterminate with `CutByLabel` too, where it was Insecure. `CutByLabel` and
  `CutBySigner` now give the same verdicts.

## [0.21.0] — 2026-12-26

A security release, together with dnsdata-js and dnsdata-rs: the verifier
could accept forged DNS responses. **Every earlier version is affected;
please upgrade.** The security advisories of this repository describe who is
affected and how. Some answers get a different verdict (see Changed), hence
a minor release.

### Security

- **Data signed with a key that is not the zone's could be Secure**
  (UF-021). A DNSKEY whose owner name was spelled differently from the
  zone's was used without having been verified, the DS records of the parent
  were consulted without having been verified, and a second DNSKEY answer
  could add a key to a DNSKEY result. The verifier now treats all spellings
  of a name as the same name, with one RRset, and uses only the keys of the
  DNSKEY RRset that chained to the DS. Affects v0.1.0 through v0.20.0.
- **Records that prove nothing were accepted as denial and wildcard proofs**
  (UF-022), so that existing data could be SecureNXDomain or SecureNoData, a
  signed zone Insecure, or a wildcard's data Secure at a name it does not
  apply to. Now: the next closer name is taken only from an RRSIG that
  verifies; an NSEC whose next name is below a name does not prove that name
  absent; an NSEC or NSEC3 expanded from a wildcard is not used; the records
  of a delegation or a DNAME do not deny the names below it, nor those of an
  apex its DS; an Opt-Out span needs the closest encloser proof; a type
  bitmap says nothing about a query for `*` and the other types 128 to 255;
  a query of type CNAME or `*` is not decided by what is at the target of a
  CNAME, nor one of type CNAME by what is at that of a DNAME; and the NSEC of
  the parent zone is not the Secure answer to a query for the NSEC at a
  delegation. Affects v0.2.0 through v0.20.0, and v0.1.0 for the last of
  these.
- **Records given to the verifier as text could say more than was signed**
  (UF-023). RRSIG dates outside the 32 bits of the field were read, so an
  expired signature could be made to look current; the target of an alias
  and the value of an answer could include extra text after the signed data.
  The DoH, DoT and authoritative resolvers read records off the wire and are
  not affected. Affects v0.1.0 through v0.20.0.
- The TTL reported with a Secure answer could be longer than the signed one,
  with every resolver (UF-023, RFC 4035 §5.3.3). Affects v0.7.0, the first
  with `Result.Answer`, through v0.20.0.
- `dnssec.Zone.CheckRRSIG`, `VerifyRRSIG`, `CheckRRSet` and `VerifyRRSet`
  reject (`SigInvalid`, no error) an RRSIG when the RRset's name is not at
  or below its signer, when its Labels field is above the name's label count
  (RFC 4035 §5.3.1), or when the wildcard owner it rebuilds is not within the
  signer (draft-zhang-dnssec-wildcard-validation-03 §4.1). Before, code that
  put the DNSKEYs of several zones in one `dnssec.Zone` could accept data at
  a name in a parent zone signed by a child zone's key, as described in "Mind
  the Gap" (arXiv 2512.11431). The verifier already rejected data of this
  shape (UF-020).

### Changed

- An Opt-Out response without the closest encloser proof that RFC 5155
  §7.2.4 has servers send is Indeterminate, or Bogus when it comes with
  unsigned data; it was Insecure.
- A wildcard answer, an NXDOMAIN or a wildcard NODATA whose next closer name
  is in an Opt-Out span is Insecure with the reason code `opt-out`, also when
  the DS answers did not show the span; it could be Secure, SecureNXDomain or
  SecureNoData (RFC 5155 §9.2).
- A query for a type from 128 to 255, such as `*`, is Indeterminate at a name
  that has records; it was SecureNoData, also for a complete answer (RFC 6840
  §4.2), or, at the owner of a CNAME, the outcome at its target (RFC 1034
  §3.6.2).
- In a zone with NSEC, a name whose wildcard is an empty non-terminal is
  SecureNoData; it was SecureNXDomain (RFC 4592 §2.2.2). The `memory`
  resolver answers such a name with NODATA; it answered NXDOMAIN.
- A query of type CNAME, NSEC or RRSIG does not follow a CNAME at the name
  asked for (RFC 1034 §3.6.2, RFC 4035 §2.5); the verifier did when the answer
  lacked the record. Without the record or a proof that it does not exist, the
  verdict is Indeterminate.
- A query of type CNAME below a DNAME is Indeterminate, also when the answer
  has the CNAME synthesised from the DNAME, which has no signature. It was
  Bogus, or the outcome at the DNAME's target when the answer lacked the
  CNAME (RFC 6672 §3.1).
- In a zone with NSEC3, a query of type NSEC at the owner of a CNAME is
  SecureNoData when its NSEC3 is in the answer; the CNAME kept that from being
  a proof (RFC 4035 §2.5). The `memory` resolver sends the NSEC3; it sent the
  CNAME.
- A query of type NSEC at a delegation that is answered with the NSEC of the
  parent zone is Indeterminate. It was Bogus, or Secure with `CutBySigner`. A
  server of both zones may answer so (RFC 4035 §3), but that record does not
  list the types at the name.
- A negative answer whose only NSEC or NSEC3 records are of the kinds no
  longer used (see Security) is Indeterminate. An NSEC3 with an unknown flag
  is ignored (RFC 5155 §8.2).
- `Result.Answer` holds what was signed: `Value` is the presentation form of
  the RDATA, as for a record read off the wire (for a type the library does
  not decode the RFC 3597 form, also when the record was given as text), the
  owner and signer names are written as names read off the wire are, in the
  letter case received, and a record received twice is listed once.
- The `TTL` in an answer, an alias step and `NegativeSOA` is not above the
  signed original TTL, nor above the time until the signature expires (RFC
  4035 §5.3.3). It was the TTL received.
- `zone.Zone` finds an RRset under any spelling of its owner name: letter
  case, escapes and the final dot make no difference. Each record keeps the
  spelling it was added with. `dnssec.EqualCanonicalNames` reads escapes and
  folds ASCII letters only (RFC 4343).
- An RRset with records of more than one class does not verify, and
  `signer.SignZone` returns an error for one. `dnssec.ParseRRSig` rejects a
  date before 1970 or after 2106.
- Only the RRSIGs by the zone the verifier walked to are checked; for the DS
  of a delegation on the way that is the parent zone. An RRSIG by another
  signer is no longer listed in `Result.Chain`, and an RRset with no RRSIG by
  its zone has the reason code `no-rrsig` (it was `no-matching-key`); the
  sentinel, `ErrSigInvalid`, is the same.
- For a wildcard just below the root, `WildcardInfo.Source` is `*.`; it was
  `*..`.

### Fixed

- An answer that writes owner names with upper-case letters validates; it
  could be Bogus. The records of one RRset may even differ in it.
- A query for a wildcard's own name, such as `*.example.test.`, validates; it
  was Bogus with `wildcard-proof-missing` (RFC 4034 §3.1.3).
- `dnssec.Zone.FindRRSIGs` compares its signer filter as a DNS name, not as a
  string.
- Documentation: the entry of 0.19.0 below says that `CutBySigner` gives the
  same verdict as the default. Two kinds of query differ. One of type DS at a
  signed delegation is Secure with `CutBySigner` and Bogus with `CutByLabel`;
  one of type RRSIG or `*` that a wildcard CNAME in an Opt-Out span answers is
  Insecure with `CutByLabel`, and Bogus or Indeterminate with `CutBySigner`.

## [0.20.0] — 2026-12-08

Released together with dnsdata-js and dnsdata-rs 0.20.0. `dnsview`
chooses its transport (UP-023), as dnsdata-rs's already did. The
library is unchanged; dnsdata-rs makes several public enums
`#[non_exhaustive]`, which is why the three move to 0.20 together.

### Added

- `dnsview -transport udp|dot|doh` chooses the transport (UP-023):
  `udp` (the default: plain DNS, TCP on truncation; `-server` is `ip` or
  `ip:port`, port 53), `dot` (DNS over TLS; `-server` is `host` or
  `host:port`, port 853, and the certificate must match the host) or
  `doh` (DNS over HTTPS; `-server` is an `https://` URL, the only
  provider). The line's `"server"` is the server as normalised for its
  transport. Without `-transport` the arguments, lines and exit codes
  are as before. Same in dnsdata-js and dnsdata-rs.

## [0.19.0] — 2026-12-07

Released together with dnsdata-js and dnsdata-rs 0.19.0. The verifier
can find the zone cuts from the RRSIG signer names and ask for the DS at
the cuts only (UP-026). It is opt-in; the default walk and every
existing field are unchanged, hence a minor release.

### Added

- Opt-in zone-cut discovery from RRSIG signer names (UP-026):
  `verifier.WithCutDiscovery(verifier.CutBySigner)`. The verifier asks
  for the answer first, takes the zone that signed it from the RRSIG
  signer name, and climbs through the signers of the DS RRsets to the
  root, so it asks for the DS at the zone cuts only, not at every label.
  The chain is then verified from the root down as before; the verdict
  and `Result.Chain` are the same, and `Result.Evidence` lacks the
  denial records of the DS queries at names that are not cuts. When the
  answer or a DS on the way gives no usable signer (an unsigned answer,
  among others) the label walk is used and a `cut-fallback` step
  (`StepCutFallback`, Detail one of the `CutFallback*` constants) is
  emitted. A negative answer takes its signer from the RRSIG over the
  SOA only. The default, `CutByLabel`, is unchanged. Same in dnsdata-js
  and dnsdata-rs.
- `dnsview -cut-discovery label|signer` (default `label`).

## [0.18.0] — 2026-12-07

Released together with dnsdata-js and dnsdata-rs 0.18.0. The reason
code of an insecure delegation says how it was found (UF-019). Two
cases that were `no-ds` now have codes of their own, a change a caller
can see in `ReasonCode`, hence a minor release; the sentinel is the
same.

### Changed

- `verifier.Result.ReasonCode` tells the three kinds of insecure
  delegation apart (UF-019). `no-ds` now means only a DS proven absent by
  an NSEC, or by an NSEC3 matching the child's name. An NSEC3 with the
  Opt-Out flag covering the child's name (RFC 5155 §6, §9.2) gives the
  new code `opt-out` (`CodeOptOut`): it proves no signed delegation
  there, not that the DS is absent. A DS RRset holding no DS of an
  implemented algorithm and digest type (RFC 4035 §5.2, RFC 6840 §5.2;
  UF-017) gives the new code `ds-unsupported` (`CodeDSUnsupported`).
  Both were `no-ds` before. The verdict (Insecure), `InsecureAt`,
  `InsecureReason` and the sentinel are unchanged: `Result.Err()` wraps
  `ErrNoDS` for all three, so `errors.Is(res.Err(), ErrNoDS)` sees every
  insecure delegation as before. Same in dnsdata-js and dnsdata-rs.
- Shared vectors: `testdata/signed/cases.json` pins `reasonCode: "no-ds"`
  on `www.insecure.test.` (an NSEC proof).

## [0.17.0] — 2026-12-07

Released together with dnsdata-js and dnsdata-rs 0.17.0. A secure
negative answer carries the SOA it came with and its negative-caching
TTL, and each alias hop its record's TTL (UP-025). New fields only;
no existing field changes its name or meaning, hence a minor release.

### Added

- `verifier.Result.NegativeSOA` (JSON `negativeSoa`, omitted when unset):
  on a `SecureNoData` or `SecureNXDomain` verdict, the SOA the negative
  answer carried, from the zone that gave it (the terminal zone after
  alias hops), when one of its RRSIGs verifies: `Zone`, the SOA's `TTL`
  as received, its `Minimum` field, and `NegativeTTL`, the smaller of the
  two, how long the negative answer may be cached (RFC 2308 §5). Without
  a verifiable SOA it is nil and the verdict is unchanged, as the SOA is
  not part of the denial proof (UP-025). Same in dnsdata-js and
  dnsdata-rs.
- `verifier.AliasStep.TTL` (JSON `aliases[].ttl`): the TTL of the signed
  CNAME or DNAME record of the hop as received; for a DNAME hop, the
  DNAME's (UP-025). Same in dnsdata-js and dnsdata-rs.
- Shared vectors: `testdata/signed/cases.json` gains the optional keys
  `negativeSoa` and `aliasTtls`, checked by all three, on the existing
  negative and alias cases, and a case for the empty non-terminal
  `wild.example.test.` (NODATA). The zone files are unchanged.

### Changed

- `resolver/memory` puts the apex SOA and its RRSIGs in every NODATA and
  NXDOMAIN answer, as the authority section of a signed negative answer
  carries them (RFC 4035 §3.1.3); they were missing.

## [0.16.0] — 2026-12-04

Released together with dnsdata-js and dnsdata-rs 0.16.0. A CNAME or
DNAME hop synthesised from a wildcard carries its `WildcardInfo`, and
it needs the proof that the next closer name does not exist; without
it the hop is Bogus where it was Secure (UP-024). Both change what
callers see, hence a minor release.

### Added

- `verifier.AliasStep.Wildcard` (JSON `aliases[].wildcard`, omitted when
  unset): a CNAME or DNAME hop whose record was synthesised from a
  wildcard carries the same `WildcardInfo` as `Result.Wildcard`, which
  still describes only the terminal answer (UP-024). Same in dnsdata-js
  and dnsdata-rs.
- Shared vectors: `testdata/signed/example.test.zone` gains the wildcard
  CNAMEs `*.wc` and `*.wcw`, and `cases.json` two cases for them and the
  optional keys `wildcard` and `aliasWildcards` (the expected wildcard
  sources of the answer and of each hop).

### Fixed

- A CNAME or DNAME synthesised from a wildcard now needs the proof that
  the next closer name does not exist, as a wildcard answer always has
  (RFC 4035 §5.3.4); without it the hop is Bogus with
  `wildcard-proof-missing` and is not followed. It was followed as
  Secure (UP-024).

## [0.15.0] — 2026-12-03

Released together with dnsdata-js 0.15.0 and the first release of
dnsdata-rs, which gives the same verdicts, `Result` JSON, presentation
strings and wire output; the three keep the same version numbers from
now on. The `evidence` keys of RRSIGs change (UF-012), and a DS RRset
with no usable DS turns a Bogus result into Insecure (UF-017), hence a
minor release. Names that hold white space, `.`, `\`, control octets or
octets above 0x7f are now presented with escapes (UF-014).

### Changed

- The key of an RRSIG in `Result.Evidence.RRSIGs` (JSON
  `evidence.rrsigs`) names the type the RRSIG covers, not the type of
  the query whose answer carried it (UF-012): the RRSIG of an NSEC that
  denies DS at `www.example.test.` is now under
  `www.example.test./NSEC`, not `www.example.test./DS`, and a CNAME's
  RRSIG under `<owner>/CNAME`, not `<owner>/A`. Keys that named the
  query type change, and signatures over one RRset that came in answers
  to different queries merge under one key. Verdicts do not change.
  mailsec-probe does not read the evidence lists.
- Domain names are presented and read with the RFC 1035 §5.1 escapes
  (UF-014): a label octet `.` or `\` is written `\.` or `\\`, and an
  octet outside 0x21–0x7e (white space, control octets, 0x80–0xff) as
  `\DDD`; the name encoders, the zone readers and the label helpers read
  `\X` and `\DDD`, and only a dot that is not escaped ends a label. So
  every name survives decode → encode, and canonical order compares
  the octets. Presentation strings and `Result` JSON values change for
  names that hold such octets only (no shared vector does); a `\` in a
  name passed in now starts an escape. New `wire.SplitLabels`,
  `wire.UnescapeLabel`, `wire.IsFullyQualified` and `wire.ErrBadEscape`.

### Fixed

- A name whose last label ends in an escaped dot (`a\.`) is relative
  everywhere a name is checked for being absolute (UF-014): the query
  builder, the strict reader's `$ORIGIN`, `Zone.ReadString`'s owner
  names, `signer.NewKey` / `GenerateKey` owners, the `SignZone` apex,
  the `memory.New` apex, and `dnssec.EqualCanonicalNames`. They took the
  escaped dot for the root label. New `wire.TrimFinalDot`.
- A delegation whose authenticated DS RRset holds no DS with an
  algorithm and a digest type the library implements is Insecure,
  reason code `no-ds` (UF-017, RFC 4035 §5.2, RFC 6840 §5.2). It was
  Bogus (`ds-mismatch`), or for an Ed448 DS a `Validate` error with an
  Indeterminate result. One usable DS keeps the usual checks, so a
  usable DS that matches no key is still Bogus. New
  `dnssec.SupportsAlgorithm` and `dnssec.SupportsDigestType` say what
  is implemented.
- `Result.Evidence` lists each DNSKEY, DS and RRSIG value once
  (UF-011). Before, a value was listed again for every CNAME / DNAME
  hop (each hop walks from the root), and when two answers carried the
  same record, such as one NSEC3 denying DS at two names. Verdicts do
  not change; the `evidence` object of a Result that followed an alias
  is shorter.
- `ResourceRecord.WireBody` / `WireBodyWith` fail with `ErrRDataFormat`
  when the type has a registered handler that rejects the value and the
  record holds no received octets (UF-013). Before, such a record, for
  example a DNSKEY without key data or a DS without digest as the RDATA
  decoder presents them, encoded to no RDATA at all.
- `dnssec.NewRRSig`, and with it `Zone.SignRR`, sets Labels as RFC
  4034 §3.1.3 does (UF-016): 0 for the root and without the `*` of a
  wildcard owner. It counted the dots, so an RRSIG made at
  `*.example.` did not verify the answers synthesised from it.
  `dnssec/signer` was already right.
- A DoH or DoT query cut short by the caller's context deadline or
  cancellation makes `Validate` return `ErrChainTimeout` (with the
  context's error in the chain), as the auth client and dnsdata-js
  already did (UF-015). Before, `resolver/doh` and `resolver/dot` kept
  the cause as text only, so the verifier reported it as
  `ErrResolver`. The clients' own per-provider / per-server timeouts
  are still resolver failures.

## [0.14.0] — 2026-12-03

Released together with dnsdata-js 0.14.0: the minor version again
means the same features in both. An alias to an empty
or root target is Bogus, as dnsdata-js already had it (UF-010), and
the OPKEY RR type is gone, since draft -01 publishes OPKEY RDATA only
as TLSA (UP-021). Both change what callers see, hence a minor release.

`dnsview` output changes in two places:

- A query whose answer is a CNAME to the root, or that falls under a
  DNAME to the root, now prints `"verdict":"bogus"` with
  `"reasonCode":"alias-target-invalid"`, `"bogusAt"` the alias owner
  and `"bogusReason":"CNAME target is empty"` (or `DNAME`); before it
  printed `secure-nodata` (CNAME) or `indeterminate` (DNAME). The exit
  status stays 0: a Bogus result is a result.
- `-type OPKEY` is still a usage error (exit 2), now reported as
  `unknown rr type: "OPKEY"` instead of "OPKEY type value not
  allocated". `-opkey` output is unchanged; it only ever read TLSA
  answers, as no OPKEY type value existed. Its help line no longer
  mentions an OPKEY type.

### Changed

- A CNAME or DNAME whose target is empty, blank, or the root is now
  Bogus with reason code `alias-target-invalid` ("CNAME target is
  empty" / "DNAME target is empty"). Before, the empty target was
  normalised to the root and chased, which gave Secure NODATA or
  Indeterminate. dnsdata-js already behaved this way. The shared
  vectors in `testdata/signed/` gain two such cases and an optional
  `reasonCode` field; every signature there was regenerated. UF-010.

### Removed

- The OPKEY RR type: `types.OPKEYMnemonic`, `types.OPKEYType` and
  `types.ErrOPKEYTypeUnallocated`. `draft-shigeya-dns-opkey-01`
  dropped the OPKEY RR and publishes OPKEY RDATA only as TLSA, so
  `StringToRRType("OPKEY")` (and `OPKEY` in zone text, and
  `dnsview -type OPKEY`) now fails with plain `ErrUnknownRRType`. OPKEY
  RDATA on TLSA (`zone.OPKEY`, `OPKEYFromTLSA`, `MatchOPKEYSPKI`, …) and
  `dnsview -opkey` stay. UP-021.

## [0.13.1] — 2026-12-03

`wire.RDataToString` no longer panics on a malformed record. dnsdata-js
had the same gaps and takes the same fix (UF-009).

### Fixed

- `wire.RDataToString` no longer panics on malformed RDATA. A name in
  RDATA that runs past the end of the RDATA (NS, CNAME, PTR, DNAME, MX,
  SRV, SOA, NSEC; RRSIG already checked its signer) is now an
  `ErrRData` error; before, an NSEC next name of that kind panicked and
  the other types returned a name made of the following record's
  octets. RDATA that does not lie within the message is also an
  `ErrRData` error instead of an out-of-range slice. A response from a
  server with such a record now fails the query rather than crashing
  the caller. Shared vectors in `testdata/rdata_bounds.json`. UF-009.

## [0.13.0] — 2026-11-11

The auth client retransmits over UDP. Until now it sent one datagram
per server and waited 5s; with a single server configured, one lost
datagram failed the query. `auth.WithTimeout` is now the wait for one
attempt (default 2s) and `auth.WithUDPAttempts` the number of
attempts per server (default 3); the context deadline bounds the
whole query. Also adds `dnsview -opkey`. Go only for now; the
dnsdata-js port is UP-022.

### Added

- `auth.WithUDPAttempts` and `auth.DefaultUDPAttempts` (3): a query is
  sent over UDP up to that many times to one server before the client
  moves to the next. Retransmissions reuse the socket and the
  transaction ID, so a late reply to an earlier transmission is
  accepted. UP-022.
- `dnsview -opkey`: a line whose validated answer is a TLSA RRset (or an
  OPKEY RRset, once that type value is allocated) also carries
  `"opkey":{"records":[{"value","usable","reason"?}],"error"?}`, the
  records read as OPKEY RDATA with the reason a record is unusable.
  `-type` defaults to TLSA under `-opkey`; NAME is the full owner name.
  A record that is not valid TLSA RDATA fails the RRset (`error`, exit
  status 1). Without `-opkey` the output is unchanged. UP-021.

### Changed

- `auth.WithTimeout` is the wait for one transport attempt (one UDP
  transmission and its reply, or one TCP exchange), and
  `auth.DefaultTimeout` is 2s (was 5s, the single UDP wait per server).
  Without a context deadline one unresponsive server now takes up to
  attempts × timeout (6s by default) before failover. A caller that
  passed its whole budget to `WithTimeout` should pass it as the
  context deadline instead, or the first attempt uses all of it.
- The auth client skips UDP datagrams that are shorter than a DNS
  header or carry another transaction ID and keeps reading until the
  attempt's deadline, instead of failing the server on the first one.
  When only such datagrams arrive, the error wraps
  `auth.ErrIDMismatch` and / or `auth.ErrResponseTooShort`, whichever
  were seen.
- The auth client honours context cancellation during a UDP wait, and
  stops trying further servers once the context is done; the error
  wraps `context.Canceled` / `context.DeadlineExceeded`, also when the
  context ends during a dial or the TCP retry.
- `dnsview` no longer passes `-timeout` to the auth client as the
  per-attempt wait; `-timeout` bounds each validation as before, and
  each query gets the client's default retransmissions.

## [0.12.0] — 2026-11-07

Adds the OPKEY resource record of `draft-shigeya-dns-opkey-00` on top
of the TLSA codec: reading OPKEY RDATA permissively with a predicate
for the records a verifier may use, strict constructors for
publishers, reading a TLSA RRset as OPKEY (the transitional form, used
until a type value is allocated) and matching a SubjectPublicKeyInfo
against an RRset. The type value is not allocated; `types.OPKEYType`
returns an error until it is. TLSA behaviour is unchanged. Go only for
now; the dnsdata-js port is UP-021.

### Added

- OPKEY RDATA (`draft-shigeya-dns-opkey-00`) in `zone`, on top of the
  TLSA codec: `OPKEY` with `Usable` / `Check` (the field restrictions of
  draft §2.1, for readers), `RData`, `String`; `NewOPKEY` and
  `NewOPKEYForSPKI` (strict, for writers); `ParseOPKEY` (presentation
  or RFC 3597 generic form); `DecodeOPKEYRData` (octets under any type
  number); `OPKEYFromTLSA` (the transitional form, a TLSA RRset);
  `MatchOPKEYSPKI` (draft §6.2: the strongest supported matching type
  among usable records). Decoding is permissive; values outside the
  restrictions decode and are unusable. UPSTREAM_FEEDBACK.md UP-021.
- `types.OPKEYType`, `types.OPKEYMnemonic`,
  `types.ErrOPKEYTypeUnallocated`. The OPKEY type value is not
  allocated: `OPKEYType` and `StringToRRType("OPKEY")` return
  `ErrOPKEYTypeUnallocated` (the latter also wraps `ErrUnknownRRType`),
  and nothing in the library queries or builds an OPKEY-typed RR.

### Changed

- `zone.NewResourceRecord` and `Zone.ReadStringStrict` wrap the type
  lookup error with `%w`, so `errors.Is` finds `types.ErrUnknownRRType`
  (and `types.ErrOPKEYTypeUnallocated`) besides `ErrPresentationFormat`.
  TLSA behaviour is unchanged.

## [0.11.0] — 2026-10-10

Names in the RDATA of NSEC, SVCB and HTTPS keep their case on the wire,
as RFC 4034 §6.2 with RFC 6840 §5.1 requires, so signatures made by
other signers (BIND keeps the case) over mixed-case NSEC next names and
SVCB / HTTPS targets verify. The NSEC case affected denial-of-existence
proofs from any zone with a mixed-case owner name. Adds
`wire.DomainNameToWirePreserveCase`. **Re-sign** zones signed by
`dnssec/signer` up to 0.10.1 that have upper-case letters in owner
names, NSEC next names or SVCB / HTTPS targets. Coordinated release with
dnsdata-js v0.11.0.

### Fixed

- Names in the RDATA of NSEC, SVCB and HTTPS keep their case on the
  wire. They were lowercased like the names of the types on the
  RFC 4034 §6.2 list, but RFC 6840 §5.1 takes NSEC off that list and
  SVCB / HTTPS were never on it, so their canonical form keeps the case.
  Signatures made by other signers (BIND `dnssec-signzone` keeps the
  case) over an NSEC with a mixed-case next name, or over an SVCB /
  HTTPS with a mixed-case target, failed to verify — through the
  resolvers for NSEC, and for zone text read with `zone` for all three.
  NS, CNAME, MX, SRV, NAPTR, RP, SOA, RRSIG and the other list types
  are still lowercased. A test vector signed by BIND is in
  `testdata/bind/`. UPSTREAM_FEEDBACK.md UF-008.
  **Re-sign** a zone signed by `dnssec/signer` up to 0.10.1 if it has an
  owner name, an NSEC next name or an SVCB / HTTPS target with upper-case
  letters: those signatures were made over the lowercased names and no
  longer verify (they did not verify with other validators either).

### Added

- `wire.DomainNameToWirePreserveCase`: `wire.DomainNameToWire` without
  the lowercasing.

### Changed

- `wire.RDataToString` prints an SVCB / HTTPS whose target has upper-case
  letters in presentation form instead of the RFC 3597 generic form,
  since the zone parser now reads it back octet for octet.

## [0.10.1] — 2026-10-06

Completes the 0.10.0 migration note for code that relied on the zone
handlers (TLSA, SMIMEA, SVCB, HTTPS, …) registered globally, and adds a
one-line way to give a Verifier its own copy of them. The default
Verifier is unchanged. Coordinated release with dnsdata-js v0.10.1.

### Added

- `verifier.WithZoneHandlers()`: the Verifier's own registry holds the
  bundled zone handlers (`zone.RegisterHandlersInto`) next to the DNSSEC
  ones. Use it when the resolver returns records in presentation form
  without their RDATA octets (e.g. an in-memory authority built from
  zone text); `zone.DefaultRegistry()` stays untouched. Combining it
  with `WithRegistry` returns `ErrConfig`.

### Changed

- The `no encoder for <name> <type>` error of a zone with its own
  registry (every Verifier's) now names `zone.RegisterHandlersInto` /
  `dnssec.RegisterHandlersInto` on that registry, and
  `verifier.WithZoneHandlers`, instead of the global
  `zone.RegisterHandlers`, which a Verifier does not see.

## [0.10.0] — 2026-10-06

Verifier results say why a validation failed and which signatures were
checked, and verification can be streamed: `Result.ReasonCode` and
`Result.Err()` (MUST 12), `ZoneStep.Signatures` (MUST 3),
`WithStepHandler` (SHOULD 14). Each Verifier owns its RR handler
registry (MUST NOT 22). **Breaking:** `NewVerifier` no longer registers
the DNSSEC handlers in the package-wide registry; code that relied on it
must call `dnssec.RegisterHandlers()` itself. **Breaking:** a Verifier
no longer sees the zone handlers registered with
`zone.RegisterHandlers()`; a resolver that returns TLSA, SVCB, … in
presentation form without their RDATA octets now fails with
`no encoder for <name> <type>`, and needs the zone handlers in the
Verifier's registry (see Changed). Includes the 0.9.1
security fixes. Coordinated release with dnsdata-js v0.10.0.

### Security

- The DNSKEY authentication fixes released in 0.9.1 are in this
  release too, with the same `AddTrustedKey` / `AddSEP` / `FindDNSKeys`
  semantics; `CheckRRSIG` applies the same rules. In
  `ZoneStep.Signatures` an RRSIG by an unauthenticated key in KSK mode
  reports `no-matching-key`, a bad signature by an authenticated one
  `invalid`.

### Added

- `zone.Registry`: a goroutine-safe map from RR type to handler
  factory. `zone.NewRegistry()`, `(*Registry).Register(rrtype,
  factory)` (a nil factory removes the entry) and `Lookup(rrtype)`.
  The package registry is now `zone.DefaultRegistry()`;
  `zone.RegisterRRHandler`, `zone.RegisterHandlers`,
  `dnssec.RegisterHandlers`, `ResourceRecord.Handler` and
  `ResourceRecord.WireBody` use it as before.
- `ResourceRecord.HandlerFrom(reg)` and `ResourceRecord.WireBodyWith(reg, b)`:
  the handler, and the wire body, through a given registry (nil means
  the default one). The handler cached on a record is tied to the
  registry that built it and is never returned for another registry.
- `zone.RegisterHandlersInto(reg)` and `dnssec.RegisterHandlersInto(reg)`:
  the same handler sets as `RegisterHandlers`, installed into a
  caller-owned registry.
- `dnssec.Zone.SetRegistry(reg)`, `Registry()` and `Handler(rr)`: a zone
  resolves its DNSKEY / RRSIG / DS / NSEC / NSEC3 handlers, and the
  RDATA of its digest targets, through its registry (default: the
  package one).
- `verifier.WithRegistry(reg)`: the registry a Verifier resolves
  handlers through.
- `dnssec.SigStatus` (`SigVerified`, `SigExpired`, `SigNotYetValid`,
  `SigUnsupportedAlgorithm`, `SigNoMatchingKey`, `SigInvalid`; `String()`
  gives `verified`, `expired`, `not-yet-valid`, `unsupported-algorithm`,
  `no-matching-key`, `invalid`), `Zone.CheckRRSIG` (one RRSIG: why it
  failed), `Zone.CheckRRSet` (every RRSIG over an rrset, as
  `[]dnssec.SigResult{RRSig, Status, Err}`) and `dnssec.RRSetVerified`
  (folds those into `VerifyRRSet`'s answer). `VerifyRRSIG` is now
  `CheckRRSIG` reduced to a bool; its results are unchanged.
- `verifier.Result.ReasonCode` (JSON `reasonCode`, omitted when empty):
  the machine-readable cause of a failing verdict, set on every Bogus
  and Insecure result. Codes and the sentinel `Result.Err()` wraps:
  `no-ds` → `ErrNoDS` (Insecure), `no-dnskey` → `ErrNoDNSKEY`,
  `trust-anchor-mismatch` → `ErrTrustAnchorMismatch`, `ds-mismatch` →
  `ErrDSMismatch`, `no-rrsig` / `no-matching-key` / `sig-invalid` →
  `ErrSigInvalid`, `sig-expired` / `sig-not-yet-valid` →
  `ErrSigExpired`, `unsupported-algorithm` → `ErrUnsupportedAlgo`,
  and `alias-loop`, `alias-limit`, `alias-target-invalid`,
  `wildcard-proof-missing` → `ErrBogus` only. Every Bogus `Err()` also
  wraps `ErrBogus`. Exported as `verifier.Code*` constants. When every
  signature over an rrset uses an unsupported algorithm, Validate still
  returns its `ErrVerifier` error with an Indeterminate result, which
  now carries `unsupported-algorithm`.
- `verifier.Result.Err()`: nil when `ReasonCode` is empty, otherwise an
  error wrapping the code's sentinel (and `ErrBogus` for Bogus) whose
  text carries the failure point and the human reason.
- `verifier.ErrBogus`, `ErrSigInvalid`, `ErrDSMismatch`: new sentinels,
  reached through `Result.Err()`. `ErrNoDS`, `ErrNoDNSKEY`,
  `ErrSigExpired`, `ErrUnsupportedAlgo` and `ErrTrustAnchorMismatch`,
  declared but never surfaced before, are now reached the same way.
  `Validate`'s own errors are unchanged.
- `verifier.ZoneStep.Signatures` (JSON `signatures`, omitted when
  empty): one `verifier.SigCheck` per RRSIG examined at the zone, in
  check order: the DS rrset of the descent into the zone, the DNSKEY
  rrset, then the answer / CNAME / DNAME rrsets verified there (denial
  NSEC / NSEC3 records are not listed). Every RRSIG over those rrsets is
  checked and listed, not only the first that verifies; verdicts are
  unchanged. `SigCheck` is `{name, rrType, keyTag, algorithm, signer,
  inception, expiration, result}` (times in UTC); `result` is one of
  `verifier.SigVerified` (`verified`), `SigExpired` (`expired`),
  `SigNotYetValid` (`not-yet-valid`), `SigUnsupportedAlgorithm`
  (`unsupported-algorithm`), `SigNoMatchingKey` (`no-matching-key`),
  `SigInvalid` (`invalid`), the classification of
  `dnssec.Zone.CheckRRSIG`.
- `verifier.WithStepHandler(func(verifier.StepEvent))`: streams the
  steps of every Validate call (DESIGN.md SHOULD 14), synchronously on
  the calling goroutine and never after Validate returns; nil (the
  default) costs nothing. `StepEvent{Kind, Zone, Sig *SigCheck,
  Detail}`; kinds `query`, `cache-hit` (Zone = queried name, Detail =
  type), `ds`, `dnskey` (Detail = `verified` or the reason code),
  `zone` (a chain step added, root first), `sig` (one per `SigCheck`
  added to the chain, Sig = a copy), `alias` (Detail = `<type> <from>
  -> <target>`), `insecure`, `bogus` (Zone = InsecureAt / BogusAt,
  Detail = `<code>: <reason>`), `answer` (last event of a call that
  returns no error; Detail = the verdict string). Exported as
  `verifier.Step*` constants.

### Changed

- `verifier.NewVerifier` no longer calls `dnssec.RegisterHandlers()`
  and leaves `zone.DefaultRegistry()` untouched (DESIGN.md MUST NOT 22).
  Each Verifier owns a registry: by default a fresh one with the DNSSEC
  handlers only (the set it used to register, so verdicts are
  unchanged), or the one given with `WithRegistry`. Code that relied on
  constructing a Verifier to register the DNSSEC handlers globally must
  call `dnssec.RegisterHandlers()` itself. A handler obtained with
  `ResourceRecord.Handler()` (default registry) is no longer the one a
  Verifier sees, so mutating it does not affect validation; pass
  `WithRegistry(zone.DefaultRegistry())` to share it.
- **Breaking:** for the same reason, the zone handlers registered with
  `zone.RegisterHandlers()` (TLSA, SMIMEA, SVCB, HTTPS, …) no longer
  reach a Verifier. Answers the bundled resolver clients receive carry
  their RDATA octets and validate as before; a resolver that returns
  such records in presentation form without octets (e.g. an in-memory
  authority built from zone text) fails with `verifier error: dnssec
  error: no encoder for <name> SVCB (…)`. Give the Verifier a registry
  with both handler sets:

  ```go
  reg := zone.NewRegistry()
  dnssec.RegisterHandlersInto(reg)
  zone.RegisterHandlersInto(reg)
  v, err := verifier.NewVerifier(verifier.WithResolver(r), verifier.WithRegistry(reg))
  ```

  or, from 0.10.1, `verifier.WithZoneHandlers()`. Handlers of your own
  registered with `zone.RegisterRRHandler` need `reg.Register` the same
  way (this note was added in 0.10.1).
- The handler cache on `zone.ResourceRecord` is now safe for concurrent
  use; a `ResourceRecord` must not be copied by value.
- A Bogus result's `Chain` now ends with a step for the zone where
  validation failed (root DNSKEY, DS or DNSKEY of the descent), with
  its DNSKEYs / DS digests as far as they were loaded, the failing
  `Signatures`, and no `SignedBy`. Before, the chain stopped at the
  last zone that validated.

### Fixed

- `verifier.ZoneStep.DSDigests` was always empty: it was read from the
  child zone, while the DS records live in the parent's response. It
  now lists the DS records that authorised the descent into the zone.

## [0.9.1] — 2026-10-06

A security fix release: v0.9.0 plus the fixes below, nothing else.

### Security

- **DNSKEY rrset signatures in KSK mode were not checked, and
  unauthenticated keys were accepted as KSKs.** An RRSIG over a DNSKEY
  rrset by a SEP-flagged key was taken as verified without checking its
  signature, any key at a name marked with `AddSEP` (which the verifier
  set for every zone) passed as a KSK, and a key without the SEP flag
  skipped the KSK check. Affects v0.1.0 through v0.9.0. A DNSKEY rrset
  now verifies only under the exact key matched by the parent's DS or a
  trust anchor (`dnssec.Zone.AddTrustedKey`; `AddSEP` is deprecated and
  no longer authenticates), whatever its SEP flag, trying every key with
  the RRSIG's key tag and algorithm.
- **DNSKEYs were taken from the answers to other queries.** A DNSKEY in
  the answer to the leaf query or a DS query joined the zone after its
  DNSKEY rrset was authenticated. Affects v0.1.0 through v0.9.0. A DNSKEY
  is now taken only from the answer to the DNSKEY query for its owner.
- Verdict change: forged data that validated Secure is now Bogus; a zone
  whose DS-matched KSK lacks the SEP flag now validates Secure instead of
  Bogus. New API: `dnssec.Zone.AddTrustedKey`, `IsTrustedKey`,
  `FindDNSKeys`.

## [0.9.0] — 2026-10-05

A diagnostic command, `dnsview`, that shows query by query what the
verifier concluded against one server. The library API and its
behaviour are unchanged. Coordinated release with dnsdata-js v0.9.0.

### Added

- `cmd/dnsview`: a diagnostic command that validates queries against
  one server (UDP, TCP on truncation) and prints, per query, one JSON
  line `{"query","server","error"?,"result"}` with the
  `verifier.Result` as it marshals itself. `-server` is required;
  `-type` (comma-separated, any case), `-anchors` (default: the
  built-in IANA root anchors), `-cd`, `-timeout` (default 10s)
  (UP-020). NAME may be given in any case, with or without the
  trailing dot: the verifier normalises it, and `query.name` echoes
  it as given. DESIGN.md §4 now states that MUST NOT 20 and 24 bind
  the library packages, not the commands under `cmd/`.

## [0.8.0] — 2026-10-03

Transports and signing: a DNS-over-TLS client, the CD bit on queries,
NSEC3 signing with NSEC3 proofs from the in-memory authority (UP-016 –
UP-019). No API is removed or changed in shape, but presentation and
verdicts change: TLSA / SMIMEA / SVCB / HTTPS RDATA is presented by
type instead of `\#`, TXT and CAA use `\DDD` escapes, and alias and
negative-proof fixes (UF-007, DNAME under opt-out NSEC3) change the
verdict of DNAME answers, alias answers from recursive resolvers and
wildcard NODATA. Answers the clients received now sign as the octets
they arrived as, so TLSA / SVCB validation needs no zone handlers.
Coordinated release with dnsdata-js v0.8.0.

### Added

- `zone.NewResourceRecordWithRData`: a record with its presentation
  value and the RDATA octets it was received as. `WireBody` writes
  those octets when no handler or built-in encoder exists for the
  type. The DoH / auth / DoT clients build their records with it.
- `wire.FlagCD`, `wire.QueryOptions` and `wire.BuildQueryWithOptions`:
  a query with the CD (checking disabled) bit, RFC 4035 §3.2.2.
  `doh.WithCheckingDisabled` and `auth.WithCheckingDisabled` set it on
  every query, so a validating upstream returns data it would reject
  as bogus instead of SERVFAIL. Off by default; queries are unchanged.
- `signer.Options.NSEC3` and `signer.BuildNSEC3`: sign with an NSEC3
  chain (RFC 5155 §7.1) and an NSEC3PARAM at the apex instead of NSEC.
  `&signer.NSEC3Options{}` is the RFC 9276 profile (no extra
  iterations, no salt); `Iterations`, `Salt` and `OptOut` (unsigned
  delegations left out of the chain, RFC 5155 §6) are options. NSEC
  stays the default. BIND's `dnssec-verify` accepts both profiles.
- `resolver/memory` answers zones signed with NSEC3 with NSEC3 proofs
  (RFC 5155 §7.2): NODATA, empty non-terminal, NXDOMAIN, wildcard
  answer and wildcard NODATA, and the referral to a delegation without
  DS, by the matching NSEC3 or, under opt-out, the closest provable
  encloser proof.
- `resolver/dot`: a DNS-over-TLS client (RFC 7858) with the shape of
  the auth and DoH clients: `NewClient`, `WithServers` (port 853 by
  default), `WithTLSConfig`, `WithTimeout`, `WithCheckingDisabled`,
  `Query`, `QueryRaw`, and `Resolve` returning a `resolver.Response`.
  The server is authenticated as in RFC 8310 strict privacy (trusted
  root, matching name or address, TLS 1.2 or later). One connection
  per query.

### Changed

- `resolver/auth` writes the TCP length prefix and the query in one
  write (RFC 7766 §8), sharing the framing with `resolver/dot`. The
  auth, DoH and DoT clients share the conversion of a response into a
  `resolver.Response`; results and errors are unchanged.
- TXT character-strings and the CAA value use RFC 1035 §5.1 escapes in
  both directions. `RDataToString` writes octets that are neither
  printable ASCII nor part of valid UTF-8 as `\DDD` (control characters
  included) instead of raw; the CAA value is quoted the same way
  instead of with Go's `%q` (`\xff`, `\n`). Reading a TXT or CAA value,
  `\DDD` is one octet and `\X` is `X`, in quoted strings and bare tokens;
  previously `\065` read as `065`. A `\DDD` above 255 is an error. A
  CAA value with escaped quotes now round-trips. Shared vectors
  "TXT control and invalid UTF-8" and "CAA non-ASCII and escapes".
- `RDataToString` writes TLSA and SMIMEA as `usage selector
  matching-type hex`, and SVCB and HTTPS as `priority target
  key=value ...` (the RFC 9460 mnemonics and `keyNNNNN`, the latter
  with a hex value) instead of the generic `\# <len> <hex>`. Both read
  back through `zone.NewResourceRecord` to the same octets; RDATA that
  would not (keys out of order, an ALPN id with `,` or non-ASCII, an
  IPv4-mapped `ipv6hint`, an uppercase target, empty TLSA data) is
  still generic, as is malformed RDATA, so it is not an error. Shared
  vectors "SVCB all keys", "SVCB keys out of order" and "TLSA empty
  data".

### Fixed

- DNAME answers validate. The leaf step tried CNAME before DNAME, and
  the CNAME synthesised from a DNAME has no RRSIG (RFC 6672 §5.3.1), so
  every name below a DNAME was Bogus (UF-007).
- Alias answers from recursive resolvers validate. The leaf step
  counted records of the asked type regardless of owner, so the alias
  target's RRset in the same answer made the walker verify a qname
  RRset that was not there (UF-007).
- Wildcard NODATA and empty non-terminal NODATA are `secure-nodata`,
  no longer `secure-nxdomain`; an NSEC matching the wildcard is no
  longer taken as its denial. NSEC3 wildcard NODATA (RFC 5155 §8.7) is
  `secure-nodata` instead of `indeterminate` (UF-007).
- `AliasStep.From` of a DNAME hop is the DNAME owner, as documented,
  instead of the name queried in that hop. CNAME hops are unchanged
  (the owner is the queried name). The queried name of a hop is the
  previous hop's `Target`.
- `resolver/memory` answers aliases as real authoritative servers do:
  a wildcard CNAME is synthesised for queries of any type (RFC 4592
  §3.3.3), not only CNAME; and a DNAME answer carries the unsigned
  CNAME synthesised from it (RFC 6672 §5.3.1).
- TLSA, SMIMEA, SVCB and HTTPS answers from the DoH / auth / DoT
  clients validate without `zone.RegisterHandlers()`. Since that RDATA
  is presented by type, only the zone handlers could encode it back for
  the RRSIG check, and validation ended in an error ("no encoder"). The
  clients now keep the received octets on the record
  (`zone.NewResourceRecordWithRData`), and `WireBody` writes them when
  no handler or built-in encoder exists for the type. `NewVerifier`
  still registers only the DNSSEC handlers. A record that still has no
  encoder fails with an error naming the registration it needs. Shared
  vector `testdata/handlers` in `verifier/`, served over UDP.
- A name below a DNAME in a zone signed with opt-out NSEC3 follows the
  DNAME. The walker asked for DS at every ancestor of the query name
  and took an opt-out NSEC3 that happened to cover the name's hash
  (sent as the denial for the DNAME owner) as proof of an unsigned
  delegation, so the verdict was Insecure at the query name with no
  DNAME hop. A name below a DNAME is never a zone cut (RFC 6672 §2.4;
  RFC 6840 §4.1), so no "no DS" proof is sought for it.

## [0.7.0] — 2026-09-24

Zone signing and offline validation: unknown RR types as first class,
a strict zone reader, canonical output, a zone signer, an in-memory
authority, and the validated answer on `Result`. No API is removed or
changed in shape, but two validation fixes change verdicts: RRSIGs
outside their validity window are now Bogus (UF-006), and RRsets whose
members differ in length now verify against other signers (UF-005).
dnsdata-js port-back of UP-010..015 and UF-005/006 is pending.

### Added

- RFC 3597 unknown types (UP-010). `StringToRRType` / `StringToRRClass`
  accept `TYPE<n>` / `CLASS<n>`; new `types.RRTypeName` /
  `types.RRClassName` never fail. `zone.ParseGenericRData`,
  `zone.NewResourceRecordFromRData`, `ResourceRecord.GenericRData`,
  `ResourceRecord.TXTStrings`, and `wire.FormatGenericRData`.
- `testdata/rdata_roundtrip.json`: RDATA round-trip vectors shared with
  dnsdata-js.
- `Zone.ReadStringStrict` and `zone.ParseError` (UP-011): a master-file
  reader that rejects, with a line number, what `ReadString` skips.
- `Zone.RecordsCanonical`, `Zone.PrintCanonical` and
  `zone.CompareCanonicalNames` (UP-012): RFC 4034 §6 canonical order.
- New package `dnssec/signer` (UP-013): key generation and loading
  (PKCS#8 PEM, BIND `.private`), DS and trust-anchor derivation,
  `BuildNSEC`, and `SignZone` with a caller-supplied validity window.
- New package `resolver/memory` (UP-014): an in-memory authority for
  signed zones usable as `verifier.Resolver`, with fault injection.
  Tests, an example and `testdata/signed/` fix validation under a
  private root via `WithTrustAnchors` and `WithClock`.
- `verifier.Result.Answer` (UP-015): the validated terminal RRset with
  presentation values, RDATA octets and TTLs, and the RRSIGs that
  verified it with their validity windows. Set only for Secure; other
  results serialise as before.

### Fixed

- A value in `\# <len> <hex>` form is written verbatim by `WireBody` for
  any type. Previously TLSA / SMIMEA / SVCB / HTTPS / unknown RDATA
  received from the wire encoded to nothing, so a correctly signed RRset
  of those types validated as Bogus.
- `SignRR` signs RRsets of types without a mnemonic instead of failing.
- RRSIG digest target orders RRset members by RDATA alone and removes
  duplicates (RFC 4034 §6.3, UF-005). RRsets whose members differ in
  length now verify against signatures made by other signers.
- The verifier enforces the RRSIG validity window against its clock
  (RFC 4035 §5.3.1, UF-006). An expired or not-yet-valid signature is
  now Bogus; previously `WithClock` was accepted and ignored. New
  `dnssec.Zone.SetClock`; without it `dnssec.Zone` does not check the
  window.

## [0.6.0] — 2026-05-20

Coordinated release with dnsdata-js v0.6.0 and mailsec-probe v0.6.0.
Skips v0.5.0 in this repo (was used for the `v0.5.0-rc.1` pre-release
during UP-009 development; the rc tag remains in place for archaeology
but is not a published stable line — pin v0.6.0 instead).

### Changed (BREAKING)

- New `resolver` package introduces `type Response { Records, AD, RCode }`,
  and both `resolver/doh.Client.Resolve` and `resolver/auth.Client.Resolve`
  now return `(resolver.Response, error)` instead of
  `([]*zone.ResourceRecord, error)`. The AD bit and RCODE from the response
  header are surfaced verbatim so consumers (notably mailsec-probe's
  `dnsclient`) no longer need to re-parse the wire message to recover them.
- Non-zero RCODE is no longer reported as `ErrResolverResponse`. The
  resolver layer returns the parsed response as data; only transport-level
  failures (network, parse) come back as errors. Callers that need
  "any non-zero RCODE is fatal" should inspect `resp.RCode` themselves.
- `verifier.Resolver.Query` and `verifier.ResolverFunc` signatures updated
  in lockstep to `(ctx, name, qtype) (resolver.Response, error)`. The
  RCODE classification policy moves into `verifier/chain.go::loadRecords`:
  RCODE 0 and 3 (NXDOMAIN) are treated as "no records present" so the
  existing NODATA / NXDOMAIN proof paths handle them; any other non-zero
  RCODE joins `ErrResolver`.

Tracked as UP-009.

## [0.4.0] — 2026-05-19

### Added

- `verifier`: pluggable `Cache` interface and built-in `MemoryCache`
  attached via `WithCache(c Cache)`. The verifier consults the cache
  before every `Resolver.Query` and stores successful responses
  (including NODATA) back into it; resolver errors are never cached.
  Sharing one `Cache` across `Validate` calls lets a batch run reuse
  root and TLD DNSKEY/DS rrsets, satisfying DESIGN.md §4 SHOULD #13.
  Ported to dnsdata-js as
  [#25](https://github.com/shigeya/dnsdata-js/pull/25) (UP-008).

## [0.3.1] — 2026-05-19

### Changed

- `resolver/doh`: default provider order changed from
  `Google → Cloudflare → Quad9` to **`Cloudflare → Google → Quad9`**.
  The new order prioritises tail-latency stability (Cloudflare's
  anycast PoP footprint is more evenly distributed worldwide,
  particularly in Asia/Pacific), keeps Google as a reliable fallback,
  and continues to place Quad9 last because its malicious-domain block
  list returns NXDOMAIN for filtered names — a behaviour that should
  not affect the common case.

  Callers that explicitly configured providers via `WithProviders` are
  unaffected. The full rationale, including provider-by-provider
  notes, is now documented in the `resolver/doh` package doc.

  No code-level API changed.


## [0.3.0] — 2026-05-19

P9 RR handler set — sixteen legacy RR handlers and the EDNS(0) OPT
pseudo-RR codec ported from dnsdata-js, all reachable through the new
`zone.RegisterHandlers()` opt-in entrypoint (no `init()` side effects,
DESIGN.md §4.21). Consumers that want every bundled handler call

```go
zone.RegisterHandlers()
dnssec.RegisterHandlers()
```

which is equivalent to dnsdata-js's `registerAllHandlers()`.

### Added

- `zone`: P9 Batch 1 — `TLSA` (RFC 6698, type 52), `SMIMEA`
  (RFC 8162, type 53), and `SSHFP` (RFC 4255, type 44) RR handlers.
  TLSA and SMIMEA share one struct since their wire and presentation
  formats are byte-for-byte identical; `smimeaFactory` forwards to
  `tlsaFactory`. Closes
  [#6](https://github.com/shigeya/dnsdata-go/issues/6); part of
  [#5](https://github.com/shigeya/dnsdata-go/issues/5).
- `zone`: P9 Batch 2 — `OPENPGPKEY` (RFC 7929, type 61), `CERT`
  (RFC 4398, type 37), and `URI` (RFC 7553, type 256) RR handlers.
  CERT accepts both numeric and mnemonic certificate-type codes
  (PKIX / SPKI / PGP / IPKIX / ISPKI / IPGP / ACPKIX / IACPKIX /
  URI / OID). Closes
  [#7](https://github.com/shigeya/dnsdata-go/issues/7).
- `zone`: P9 Batch 3 — `HINFO` (RFC 1035 §3.3.2, type 13) and
  `RP` (RFC 1183 §2.2, type 17) RR handlers. New
  `parseCharacterStrings` helper handles RFC 1035 §5.1 lexing and
  is reusable by future handlers. Closes
  [#8](https://github.com/shigeya/dnsdata-go/issues/8).
- `zone`: P9 Batch 4 — `EUI48` (RFC 7043 §3, type 108) and `EUI64`
  (RFC 7043 §4, type 109) RR handlers. One `EUI` struct with a
  `ByteLen` field handles both. Closes
  [#9](https://github.com/shigeya/dnsdata-go/issues/9).
- `zone`: P9 Batch 5 — `CSYNC` (RFC 7477, type 62) RR handler.
  Closes [#10](https://github.com/shigeya/dnsdata-go/issues/10).
- `zone`: P9 Batch 6 — `LOC` (RFC 1876, type 29) and `NAPTR`
  (RFC 3403, type 35) RR handlers. LOC parses
  degrees-only, degrees-minutes, and full degrees-minutes-seconds(.frac)
  forms with N/S/E/W directions; SIZE / HORIZ_PRE / VERT_PRE encode
  as mantissa<<4 | exponent centimetres. Closes
  [#11](https://github.com/shigeya/dnsdata-go/issues/11).
- `zone`: P9 Batch 7 — `SVCB` (RFC 9460, type 64) and `HTTPS`
  (RFC 9460 §9.1, type 65) RR handlers. SVCB and HTTPS share the
  identical wire and presentation format byte-for-byte; one `SVCB`
  struct backs both. Initial SvcParamKey registry covers `mandatory`,
  `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ech`, `ipv6hint`,
  plus the open-ended `keyNNNNN` form for unassigned codepoints.
  Presentation order does not matter — params are sorted by key
  before encoding so wire output is always §2.2-conformant. Closes
  [#12](https://github.com/shigeya/dnsdata-go/issues/12).
- `wire`: P9 Batch 8 — `EDNS` / OPT pseudo-RR codec (RFC 6891). OPT
  lives in `wire/` rather than `zone/` because it is a meta-RR that
  appears in DNS message additional sections, never in zone files,
  and `wire.BuildQuery` already emits an OPT pseudo-RR inline.
  `wire.EDNS` exposes `Encode(b *Builder)`, `DecodeOPT(data []byte)`,
  and `FindOption(code)`, plus well-known option-code constants
  (NSID / ClientSubnet / Cookie / Padding / Chain). Defaults match
  dnsdata-js: `UDPPayloadSize=0` encodes as 4096, `DOBit=false`.
  Byte-for-byte compatible with `wire.BuildQuery`'s existing OPT
  output (verified by `TestEDNS_BuildQueryParity`). Closes
  [#13](https://github.com/shigeya/dnsdata-go/issues/13).
- `zone.RegisterHandlers()` — new opt-in entrypoint that registers
  every P9 RR handler. Parallels `dnssec.RegisterHandlers()`.

### Changed

- `wire`: `EncodeTypeBitmap` / `DecodeTypeBitmap` moved from
  `dnssec/` to `wire/` (their natural home — they encode and decode
  a wire-format bitmap of RR-type numbers). `dnssec.EncodeTypeBitmap`
  / `DecodeTypeBitmap` remain as thin delegating wrappers so existing
  callers and tests do not break; new code should reach for
  `wire.EncodeTypeBitmap` directly.

### Documentation

- README.md slimmed down; sibling-implementation model (cross-repo
  module mapping, drift policy, feature origin tagging) extracted to
  [`docs/SIBLING.md`](docs/SIBLING.md), which links to the workspace
  `DESIGN.md` as the source of truth.
- Position `dnsdata-go` and `dnsdata-js` as equal sibling
  implementations (Model C). README, DESIGN, and UPSTREAM_FEEDBACK
  reframed away from a fixed TS → Go direction; UF-NNN / UP-NNN
  remain as the Go-side catalogue of the bidirectional feedback
  channel. ([#3](https://github.com/shigeya/dnsdata-go/pull/3))
- UPSTREAM_FEEDBACK.md: UP-001 … UP-006 marked landed-upstream
  (dnsdata-js PRs #17, #19, #21, #22, #23, #24). Added UP-007
  recording the DoH port-back to dnsdata-js.

## [0.2.2] — 2026-05-18

### Fixed

- `verifier`: chain descent no longer terminates at the first non-cut
  label, so DNSSEC-signed names that live one or more labels below an
  unsigned intermediate name (typical case: `*.ad.jp`, `*.co.jp`,
  `*.ne.jp`, `*.kyoto.jp`, …) now validate as Secure instead of being
  misreported as Bogus at the closest signed ancestor. The descent
  loop previously `goto`-jumped to the leaf step on the first
  `descendNoCut` outcome, so e.g. `wide.ad.jp.` was leaf-resolved
  against `jp.`'s keys (RRSIG-over-leaf failed against the wrong
  zone). The fix is to `continue` past empty non-terminals and keep
  walking until a real zone cut is reached or `descendantZones` is
  exhausted. ([#1](https://github.com/shigeya/dnsdata-go/issues/1))

## [0.2.1] — 2026-05-18

### Fixed

- `resolver/{doh,auth}.Resolve` now surface the authority section of
  the response in addition to the answer section. The previous
  implementation intentionally dropped authority records, which silently
  disabled the v0.2.0 NSEC / NSEC3 negative-proof support: a verifier
  built on top of these resolvers could not locate the no-DS proof in
  the parent zone's response, so any unsigned name under an NSEC3-with-
  opt-out zone (e.g. an unsigned `.com` child) was misclassified as
  Bogus rather than Insecure. The additional section is still ignored
  (glue / EDNS OPT are not part of the validated rrset surface).
  Discovered while integrating dnsdata-go into mailsec-probe; verified
  against `google.com` / `amazon.com` (now Insecure) and
  `iana.org` / `cloudflare.com` / `example.com` (still Secure).

## [0.2.0] — 2026-05-17

Negative-proof support and alias / wildcard chasing. The chain
validator can now classify the full set of RFC 4033 §5 outcomes plus
the secure-negative variants, follow CNAME / DNAME redirections, and
validate wildcard-synthesised positive answers.

### Added

- `dnssec/` — NSEC / NSEC3 negative-proof primitives.
  - `CompareCanonicalNames` / `EqualCanonicalNames` (RFC 4034 §6.1
    canonical name comparator with wrap-around-safe ordering).
  - `NSEC.MatchesName` / `NSEC.CoversName` / `NSEC.ProvesNoData` /
    `NSEC.ProvesNoDS`.
  - `NSEC3.HasOptOut` / `NSEC3.CoversHash` / `NSEC3.ProvesNoData` /
    `NSEC3.ProvesNoDS`, plus `OwnerHashFromName` for decoding the
    leftmost base32hex label of an NSEC3 owner.
- `verifier/` — three new verdict-producing capabilities.
  - **Insecure-delegation classification.** `descendInto` consults
    the parent zone's NSEC / NSEC3 records when DS is absent: a
    valid proof flips the verdict to `Insecure` and records the
    proof source in the new `Result.InsecureReason` field.
    Supported proof shapes are matching NSEC, matching NSEC3, and
    covering NSEC3 with opt-out (RFC 5155 §6).
  - **Leaf NODATA / NXDOMAIN classification.** `Validate` leaf step
    consults NSEC / NSEC3 NODATA proofs (matching NSEC/NSEC3 with
    qtype absent from bitmap) and NXDOMAIN proofs (NSEC covering
    qname + wildcard-non-existence NSEC; or RFC 5155 §8.4
    three-record NSEC3 closest-encloser proof).
  - **CNAME / DNAME chasing.** `Validate` follows up to
    `MaxAliasHops` (10) CNAME or DNAME redirections, restarting the
    chain walk for each new qname. Each hop is captured as an
    `AliasStep` in `Result.Aliases`. Verdict is worst-of across
    hops. Loops are reported as Bogus with reason "alias loop
    detected"; chains longer than `MaxAliasHops` are reported as
    Bogus with reason "alias chain exceeded N hops".
  - **Wildcard-synthesised positive answers.** When a covering
    RRSIG's `Labels` field is fewer than the qname's label count,
    the validator detects wildcard synthesis (RFC 4034 §3.1.3),
    reconstructs the wildcard owner for digest computation, and
    requires a signed NSEC / NSEC3 proof that the next-closer name
    does not exist (RFC 4035 §5.3.4). On success the verdict
    stays Secure and the new `Result.Wildcard` field carries the
    reconstructed wildcard owner, closest encloser, next-closer
    name, and proof source. Missing or invalid non-existence proof
    classifies the answer Bogus.
- `dnssec.LabelCount`, `dnssec.LastNLabels` — RFC 4034 §3.1.3
  helpers used by the wildcard reconstructor (and reusable by
  callers porting the same logic to other RR types).
- `Result.Wildcard *WildcardInfo` field (JSON-omitempty).
- Two new verdicts: `VerdictSecureNoData` (JSON `"secure-nodata"`)
  and `VerdictSecureNXDomain` (JSON `"secure-nxdomain"`). The four
  existing verdict strings are unchanged.
- `Result.InsecureReason`, `Result.NegativeReason`, and
  `Result.Aliases` (all JSON-omitempty).

### Changed

- `Verdict` enum widened from 4 to 6 states (`MUST 2` and `MUST 11`
  in DESIGN.md §4 updated to match). Consumers that only match on
  the original four strings still see them; consumers that want
  fine-grained secure-negative routing can read the new dashed names.
- `Validate` refactored internally into `validateOneHop` +
  `resolveLeaf` + outer alias loop. Public signature unchanged.
  Existing callers see identical behaviour for non-aliased queries.
- `verifier/doc.go` "Out of scope" list now only retains RFC 5011
  trust-anchor rollover and the DNSKEY / DS cache.
- `dnssec.Zone.CreateDigestTarget` reads `rrsig.Labels` to decide
  whether to substitute the wildcard owner for digest header
  construction. Non-wildcard callers are unaffected because the
  reconstruction branch only fires when `Labels` is strictly less
  than the rrset owner's label count.

## [0.1.0] — Initial release

End-to-end DNSSEC chain validation in pure Go, no external DNS
library, crypto from the standard library only. Walks the chain of
trust from a configured (or built-in) root trust anchor down to a
caller-supplied `(qname, qtype)`, returning a four-state verdict and
the raw DS / DNSKEY / RRSIG evidence consumed along the way.

### Added

- `types/` — RR type / class / opcode / rcode / DNSSEC algorithm
  enums and string conversion. Sentinel error types so callers can
  classify unknown values with `errors.Is`.
- `wire/` — DNS wire-format codec.
  - Domain-name encoder (`DomainNameToWire`) with RFC 1035 label /
    name length validation and RFC 4034 §6.2 canonical lower-casing.
  - Compression-pointer-aware name decoder (`ParseDomainName`) with
    cycle detection and a hop cap.
  - `Builder` for incremental wire-format assembly.
  - `ParseMessage` decodes header + question + answer / authority /
    additional sections into `RawMessage` and `RawRR`.
  - `RDataToString` per-type RDATA → presentation decoder for A,
    AAAA, NS, CNAME, PTR, DNAME, MX, TXT, SOA, SRV, CAA, DNSKEY,
    CDNSKEY, DS, CDS, RRSIG, NSEC, NSEC3, NSEC3PARAM. Unknown types
    use the RFC 3597 §5 generic form.
  - `BuildQuery` / `BuildQueryWithID` / `RandomQueryID` shared by
    both transports, producing an EDNS(0) OPT pseudo-RR with the DO
    bit set so responses include DNSSEC RRSIGs.
- `zone/` — zone-file parser, `ResourceRecord`, pluggable
  `RecordHandler` registry consumed by DNSSEC RR types.
- `dnssec/` — DNSSEC RR handlers and chain operations.
  - `DNSKey` — RFC 4034 Appendix B key-tag (incl. RSAMD5 special
    case), public-key materialisation, Sign / Verify across RSA
    PKCS#1 v1.5 (SHA-1 / SHA-256 / SHA-512), ECDSA P-256 / P-384,
    Ed25519.
  - `RRSig` / `DS` / `NSEC` / `NSEC3` / `NSEC3PARAM` with
    presentation parsing, wire encoding, type-bitmap codec
    (RFC 4034 §4.1.2), and RFC 5155 §5 NSEC3 hash.
  - `Zone` wraps `zone.Zone` with parent pointer, SEP set,
    RFC 4034 §6.2 canonical digest-target builder, and
    KSK / ZSK / CSK verification modes.
  - Root trust anchors — built-in KSK-2017 and KSK-2024 (IANA), and
    `RootAnchors` JSON shape shared with dnsdata-js for
    `~/.dnsdata/root-anchors.json` interop.
  - `RegisterHandlers()` opt-in registration (no `init()` side
    effects per DESIGN.md §4.21).
- `resolver/doh/` — RFC 8484 DoH client.
  - `NewClient`, `Query`, `QueryRaw`, `Resolve`. Provider failover
    (Google → Cloudflare → Quad9 by default), custom HTTP client
    injection, configurable User-Agent.
  - `Resolve` parses responses into `[]*zone.ResourceRecord`
    suitable for direct use as a `verifier.Resolver`.
- `resolver/auth/` — UDP / TCP plain-DNS client.
  - `NewClient`, `Query`, `QueryRaw`, `Resolve`. UDP-first with
    transparent TCP fallback on truncation (RFC 1035 §4.2.1),
    multi-server failover, per-server timeout in addition to
    context deadline, transaction-ID validation, configurable
    `Dialer` injection.
  - `Resolve` parses responses into `[]*zone.ResourceRecord` the
    same way DoH does.
  - Callers must supply server addresses explicitly via
    `WithServers`; the package does not read `/etc/resolv.conf`.
- `verifier/` — DNSSEC chain-of-trust walker.
  - `NewVerifier`, `Validate(ctx, qname, qtype)`.
  - Four-state `Verdict` (`secure | insecure | bogus |
    indeterminate`).
  - JSON-marshallable `Result` with chain summary, bogus-at /
    bogus-reason, evidence captured as presentation text.
  - `Resolver` interface + `ResolverFunc` adapter; works with both
    transports without a shim package.
  - Trust anchors caller-supplied, defaulting to the embedded
    IANA root anchors.

### Documentation

- `DESIGN.md` covers package layout, public API, MUST / SHOULD /
  MAY / MUST NOT contract, porting policy, and roadmap.
- `UPSTREAM_FEEDBACK.md` records both UF-NNN deviation fixes for
  dnsdata-js bugs encountered during porting (UF-001 … UF-004) and
  UP-NNN port-back proposals for new functionality shipped here
  (UP-001 verifier, UP-002 message parser + RData decoders, UP-003
  auth resolver).
- `CLAUDE.md` is the operating manual for further work in this
  repository with Claude Code.

### Not yet implemented

These are tracked in `verifier/doc.go` and the relevant UP entries:

- NSEC / NSEC3 negative-proof handling (used to distinguish Insecure
  from Bogus at no-DS delegations).
- CNAME / DNAME chasing.
- RFC 5011 automatic trust-anchor rollover.
- Cross-call DNSKEY / DS cache (SHOULD #13 in DESIGN.md).
- Helper converters to `miekg/dns.RR` (MAY #17).

[0.3.0]: https://github.com/shigeya/dnsdata-go/releases/tag/v0.3.0
[0.2.2]: https://github.com/shigeya/dnsdata-go/releases/tag/v0.2.2
[0.2.1]: https://github.com/shigeya/dnsdata-go/releases/tag/v0.2.1
[0.2.0]: https://github.com/shigeya/dnsdata-go/releases/tag/v0.2.0
[0.1.0]: https://github.com/shigeya/dnsdata-go/releases/tag/v0.1.0
