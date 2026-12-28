package verifier

import (
	"fmt"
	"time"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/zone"
)

// Verifier is the chain-of-trust walker. Construct with [NewVerifier].
//
// Instances hold no global state: every field is set once at
// construction and treated as read-only afterwards. Multiple
// Verifiers can run concurrently against different resolvers / trust
// anchors without interference (DESIGN.md MUST NOT 22).
type Verifier struct {
	resolver Resolver
	anchors  *dnssec.RootAnchors
	now      func() time.Time
	cache    Cache
	verified *dnssec.VerifiedSignatures
	registry *zone.Registry
	// zoneHandlers is set by [WithZoneHandlers].
	zoneHandlers bool
	onStep       func(StepEvent)
	cutDiscovery CutDiscovery
}

// Option configures a [Verifier] at construction time.
type Option func(*Verifier)

// WithResolver attaches the transport. A resolver is REQUIRED;
// [NewVerifier] returns [ErrConfig] if none is supplied.
func WithResolver(r Resolver) Option {
	return func(v *Verifier) { v.resolver = r }
}

// WithTrustAnchors overrides the built-in IANA root anchors. Useful
// for test setups that mint their own root KSK.
func WithTrustAnchors(a *dnssec.RootAnchors) Option {
	return func(v *Verifier) { v.anchors = a }
}

// WithClock overrides the source of "now" used to compare against
// RRSIG inception / expire windows. Tests freeze time; production
// callers normally do not need this option. nil stands for the system
// clock, as without the option.
func WithClock(now func() time.Time) Option {
	if now == nil {
		now = time.Now
	}
	return func(v *Verifier) { v.now = now }
}

// WithCache attaches a pluggable [Cache] consulted before every
// resolver query. The cache is shared across Validate calls on the
// same Verifier, which is the intended way to reuse root / TLD
// DNSKEY rrsets across a batch run (DESIGN.md §4 SHOULD #13).
//
// Passing a nil Cache is equivalent to not setting the option:
// the verifier behaves as if no cache layer existed.
func WithCache(c Cache) Option {
	return func(v *Verifier) { v.cache = c }
}

// WithVerifiedSignatures makes the Verifier remember in s the signatures
// that verify, and skip the public-key computation for those s holds
// already, from an earlier Validate call or from another Verifier. Use it to
// validate a number of names one after another: each chain starts at the
// root, so they share many signatures. The caller decides how long s is
// used, by creating and dropping it, as with [WithCache].
//
//	s := dnssec.NewVerifiedSignatures()
//	v, err := verifier.NewVerifier(verifier.WithResolver(r),
//		verifier.WithCache(verifier.NewMemoryCache()), verifier.WithVerifiedSignatures(s))
//
// Only the time differs: a Validate call returns the same Result, whatever s
// holds. The validity window of each signature, the keys and the DS records
// are checked each time ([dnssec.VerifiedSignatures]), and a signature found
// in s counts toward the limit on signature checks as the others do.
//
// Passing nil is equivalent to not setting the option.
func WithVerifiedSignatures(s *dnssec.VerifiedSignatures) Option {
	return func(v *Verifier) { v.verified = s }
}

// WithRegistry makes the Verifier resolve record handlers through reg
// instead of its own registry of the DNSSEC handlers. Use it to add
// handlers, e.g. the zone types:
//
//	reg := zone.NewRegistry()
//	dnssec.RegisterHandlersInto(reg)
//	zone.RegisterHandlersInto(reg)
//	v, err := verifier.NewVerifier(verifier.WithResolver(r), verifier.WithRegistry(reg))
//
// reg must hold the DNSSEC handlers ([dnssec.RegisterHandlersInto]) for
// validation to succeed. A nil reg is equivalent to not setting the
// option. Passing [zone.DefaultRegistry] shares the process-wide
// registry, and with it the handlers that [zone.ResourceRecord.Handler]
// returns. It cannot be combined with [WithZoneHandlers].
func WithRegistry(reg *zone.Registry) Option {
	return func(v *Verifier) { v.registry = reg }
}

// WithZoneHandlers adds the bundled zone handlers
// ([zone.RegisterHandlersInto]: TLSA, SMIMEA, SVCB, HTTPS, …) to the
// Verifier's own registry, next to the DNSSEC handlers. Use it when the
// resolver returns records in presentation form without their RDATA
// octets, e.g. an in-memory authority built from zone text, so that
// they encode for signature checks. It is the shorthand for the
// [WithRegistry] example above and, like the default, leaves
// [zone.DefaultRegistry] untouched. [NewVerifier] returns [ErrConfig]
// if [WithRegistry] is also given.
//
// A record that does carry its octets is then encoded by its handler
// from the presentation form rather than written as received.
func WithZoneHandlers() Option {
	return func(v *Verifier) { v.zoneHandlers = true }
}

// NewVerifier constructs a Verifier with the supplied options. A
// resolver is required.
//
// The Verifier resolves record handlers through a [zone.Registry] it
// owns: by default a fresh one holding the DNSSEC handlers
// ([dnssec.RegisterHandlersInto]), or the one given with [WithRegistry].
// NewVerifier does not touch [zone.DefaultRegistry] (DESIGN.md MUST NOT
// 22). The zone handlers are not in the default set: an answer the
// resolver clients received (TLSA, SVCB, …) carries its RDATA octets,
// which sign as they are ([zone.NewResourceRecordWithRData]). A
// resolver that returns such records without their octets needs
// [WithZoneHandlers].
//
// Records are shared with the resolver and any [Cache]. A handler
// cached on a record is tied to the registry that built it
// ([zone.ResourceRecord.HandlerFrom]), so Verifiers with different
// registries sharing one cache stay independent.
func NewVerifier(opts ...Option) (*Verifier, error) {
	v := &Verifier{
		anchors: dnssec.BuiltinRootAnchors(),
		now:     time.Now,
	}
	for _, opt := range opts {
		opt(v)
	}
	if v.resolver == nil {
		return nil, fmt.Errorf("%w: WithResolver is required", ErrConfig)
	}
	if v.registry != nil && v.zoneHandlers {
		return nil, fmt.Errorf("%w: WithRegistry and WithZoneHandlers are exclusive", ErrConfig)
	}
	if v.registry == nil {
		v.registry = zone.NewRegistry()
		dnssec.RegisterHandlersInto(v.registry)
		if v.zoneHandlers {
			zone.RegisterHandlersInto(v.registry)
		}
	}
	return v, nil
}
