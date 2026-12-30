package verifier

import "github.com/shigeya/dnsdata-go/dnssec"

// maxNSEC3Hashes is the largest number of NSEC3 hashes computed during one
// Validate call. Names are hashed before a signature is checked, with the
// parameters of every NSEC3 received, so the responses must not choose the
// number freely.
//
// The answers of signed zones stay below it. The NSEC3s of a zone share one
// set of parameters, and a name is hashed for the zone it is in, so the
// names are the query name, its ancestors up to the root and a wildcard, at
// most 129 for the 127 labels a name can have, at each of the
// 1 + [MaxAliasHops] names of an alias chain: 1,419 hashes in all, and twice
// as many while a zone replaces its parameters and has both sets.
const maxNSEC3Hashes = 3000

// nsec3Params are the parameters of an NSEC3 hash (RFC 5155 §5), of which
// SHA-1 is the only algorithm.
type nsec3Params struct {
	iterations uint16
	salt       string
}

type nsec3HashInput struct {
	name   string
	params nsec3Params
}

// nsec3Hashes computes the NSEC3 hashes of one Validate call, each once,
// up to [maxNSEC3Hashes]. Past that it is exhausted and gives no hash, not
// even one computed before: no NSEC3 is then used in a proof, as if the
// responses had none.
type nsec3Hashes struct {
	computed  map[nsec3HashInput][]byte // nil for a name that has no hash
	exhausted bool
	sets      map[*dnssec.Zone]*nsec3Set // of the answer at hand
}

func newNSEC3Hashes() *nsec3Hashes {
	return &nsec3Hashes{computed: map[nsec3HashInput][]byte{}, sets: map[*dnssec.Zone]*nsec3Set{}}
}

// forget drops what is kept of the answer at hand.
func (h *nsec3Hashes) forget() { clear(h.sets) }

// of returns H(name) under params; ok is false when there is none.
func (h *nsec3Hashes) of(name string, params nsec3Params) (hash []byte, ok bool) {
	if h.exhausted {
		return nil, false
	}
	in := nsec3HashInput{name, params}
	if hash, seen := h.computed[in]; seen {
		return hash, hash != nil
	}
	if len(h.computed) >= maxNSEC3Hashes {
		h.exhausted = true
		return nil, false
	}
	hash, err := dnssec.ComputeNSEC3Hash(name, nsec3HashSHA1, params.iterations, []byte(params.salt))
	if err != nil {
		hash = nil
	}
	h.computed[in] = hash
	return hash, hash != nil
}

// nsec3Set holds the NSEC3s of a zone for the names to be tested against
// them. A name is hashed with the parameters of all of them, never of a
// part, so neither the number of hashes nor the verdict depends on the
// order of the records.
type nsec3Set struct {
	hashes  *nsec3Hashes
	params  []nsec3Params // the distinct ones
	records []nsec3Record
	byOwner map[nsec3Owner][]nsec3Candidate
}

// nsec3Record is a candidate and the index of its parameters.
type nsec3Record struct {
	nsec3Candidate
	params int
}

// nsec3Owner is an owner hash under the parameters of that index.
type nsec3Owner struct {
	params int
	hash   string
}

// nsec3sOf returns the NSEC3s of z, an answer of the zone named zoneName, that
// can take part in a proof ([nsec3Handlers]), or none once h is exhausted.
func (h *nsec3Hashes) nsec3sOf(z *dnssec.Zone, zoneName string) *nsec3Set {
	if set, seen := h.sets[z]; seen {
		return set
	}
	set := &nsec3Set{hashes: h, byOwner: map[nsec3Owner][]nsec3Candidate{}}
	if h.exhausted {
		return set
	}
	h.sets[z] = set
	index := map[nsec3Params]int{}
	for _, c := range nsec3Handlers(z, zoneName) {
		p := nsec3Params{iterations: c.h.Iterations, salt: string(c.h.Salt)}
		i, seen := index[p]
		if !seen {
			i = len(set.params)
			index[p] = i
			set.params = append(set.params, p)
		}
		set.records = append(set.records, nsec3Record{c, i})
		owner := nsec3Owner{i, string(c.ownerHash)}
		set.byOwner[owner] = append(set.byOwner[owner], c)
	}
	return set
}

// hashesOf returns H(name) under each of s.params, or nil when there is
// none.
func (s *nsec3Set) hashesOf(name string) [][]byte {
	out := make([][]byte, 0, len(s.params))
	for _, p := range s.params {
		hash, ok := s.hashes.of(name, p)
		if !ok {
			return nil // exhausted, or name has no hash under any parameters
		}
		out = append(out, hash)
	}
	return out
}

// matching returns the NSEC3s whose owner hash is H(name). Their signatures
// are not looked at.
func (s *nsec3Set) matching(name string) []nsec3Candidate {
	var out []nsec3Candidate
	for i, hash := range s.hashesOf(name) {
		out = append(out, s.byOwner[nsec3Owner{i, string(hash)}]...)
	}
	return out
}

// covering returns the NSEC3s whose range has H(name). Their signatures are
// not looked at.
func (s *nsec3Set) covering(name string) []nsec3Candidate {
	hashes := s.hashesOf(name)
	if len(hashes) == 0 {
		return nil
	}
	var out []nsec3Candidate
	for _, r := range s.records {
		if r.h.CoversHash(r.ownerHash, hashes[r.params]) {
			out = append(out, r.nsec3Candidate)
		}
	}
	return out
}
