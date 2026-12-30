package zone

import (
	"fmt"
	"math"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"

	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/wire"
)

// HandlerFactory constructs a [RecordHandler] for a given parent record and
// its presentation-form value. Registered through [Registry.Register] or
// [RegisterRRHandler].
type HandlerFactory func(rr *ResourceRecord, value string) RecordHandler

// RecordHandler is the abstract data handler for a single RR type. Each
// concrete handler knows how to serialise its RDATA into wire form.
//
// The Go port replaces TypeScript's `abstract class` and getter chain with
// a small interface: handlers delegate label / ttl / type / class / value
// to the parent ResourceRecord rather than re-exposing them, so callers
// usually only touch [WireBody] and [Clone].
type RecordHandler interface {
	// WireBody appends `rdlength(uint16) + rdata` for this record to b.
	WireBody(b *wire.Builder) error
	// Clone returns a deep copy of the handler detached from any
	// parent record (used by tests and by zone-walking helpers).
	Clone() RecordHandler
}

// ResourceRecord is the textual form of a single DNS RR. The presentation
// value (`Value`) is stored verbatim; structured RDATA is parsed lazily
// by the handler (if any) or by the built-in switch in [ResourceRecord.WireBody].
//
// A ResourceRecord must not be copied after first use (it caches its
// handler); pass it by pointer.
type ResourceRecord struct {
	Label   string
	TTL     uint32
	Class   uint16
	Type    uint16
	Value   string
	handler atomic.Pointer[handlerEntry] // see HandlerFrom
	rdata   []byte                       // the RDATA as received, see NewResourceRecordWithRData
}

// NewResourceRecordWithRData is [NewResourceRecord] for a record read
// off the wire: value is its presentation form and rdata the RDATA
// octets it was decoded from. [ResourceRecord.WireBody] writes rdata
// when no handler or built-in encoder is available for the type, so a
// received record still encodes (and its RRSIG verifies) without the
// zone handlers registered. rdata is copied.
func NewResourceRecordWithRData(label string, ttl uint32, class, rrtype any, value string, rdata []byte) (*ResourceRecord, error) {
	if len(rdata) > maxRDataLength {
		return nil, fmt.Errorf("%w: RDATA length %d", ErrRDataFormat, len(rdata))
	}
	rr, err := NewResourceRecord(label, ttl, class, rrtype, value)
	if err != nil {
		return nil, err
	}
	rr.rdata = append([]byte{}, rdata...)
	return rr, nil
}

// NewResourceRecord constructs an RR from its textual fields. class and
// rrtype may be either numeric ([types.ClassIN], [types.TypeA], …) or
// their mnemonic strings ("IN", "A", …).
//
// Returns [ErrPresentationFormat] if a mnemonic class or type is unknown, or
// a numeric one does not fit in 16 bits.
func NewResourceRecord(label string, ttl uint32, class, rrtype any, value string) (*ResourceRecord, error) {
	c, err := coerceClass(class)
	if err != nil {
		return nil, err
	}
	t, err := coerceType(rrtype)
	if err != nil {
		return nil, err
	}
	return &ResourceRecord{
		Label: label,
		TTL:   ttl,
		Class: c,
		Type:  t,
		Value: value,
	}, nil
}

func coerceClass(v any) (uint16, error) {
	switch x := v.(type) {
	case string:
		c, err := types.StringToRRClass(x)
		if err != nil {
			return 0, fmt.Errorf("%w: %v", ErrPresentationFormat, err)
		}
		return c, nil
	case uint16:
		return x, nil
	case int:
		return intCode(x, "class")
	}
	return 0, fmt.Errorf("%w: unsupported class type %T", ErrPresentationFormat, v)
}

// intCode returns x as the 16-bit code named what. One out of range is
// [ErrPresentationFormat]; its low 16 bits are another code.
func intCode(x int, what string) (uint16, error) {
	if x < 0 || x > math.MaxUint16 {
		return 0, fmt.Errorf("%w: %s %d is not a number of 16 bits", ErrPresentationFormat, what, x)
	}
	return uint16(x), nil
}

func coerceType(v any) (uint16, error) {
	switch x := v.(type) {
	case string:
		t, err := types.StringToRRType(x)
		if err != nil {
			return 0, fmt.Errorf("%w: %w", ErrPresentationFormat, err)
		}
		return t, nil
	case uint16:
		return x, nil
	case int:
		return intCode(x, "type")
	}
	return 0, fmt.Errorf("%w: unsupported type %T", ErrPresentationFormat, v)
}

// Handler returns the type-specific handler for this RR built by the
// default registry's factory; see [ResourceRecord.HandlerFrom].
func (rr *ResourceRecord) Handler() RecordHandler {
	return rr.HandlerFrom(defaultRegistry)
}

// HandlerFrom returns the type-specific handler for this RR built by
// reg's factory (constructing it on first access), or nil if reg has no
// factory for the type. A nil reg means [DefaultRegistry].
//
// A value in RFC 3597 generic form (`\# <len> <hex>`) is decoded from
// its octets by type, so a known type received as generic RDATA still
// yields its structured handler.
//
// The handler is cached on the record together with the Registry that
// built it, and the cache is only returned to a caller passing that same
// Registry: a record shared between users of different registries (for
// example two Verifiers sharing one cache) never hands one registry's
// handler to the other. The cache holds one entry; alternating
// registries rebuild the handler. Safe for concurrent use.
func (rr *ResourceRecord) HandlerFrom(reg *Registry) RecordHandler {
	reg = reg.orDefault()
	if e := rr.handler.Load(); e != nil && e.reg == reg {
		return e.handler
	}
	f := reg.Lookup(rr.Type)
	if f == nil {
		return nil
	}
	h := rr.buildHandler(f)
	if h == nil {
		return nil
	}
	rr.handler.Store(&handlerEntry{reg: reg, handler: h})
	return h
}

// buildHandler runs factory on the record's value, decoding a generic
// value by type first. Returns nil when the value does not decode.
func (rr *ResourceRecord) buildHandler(factory HandlerFactory) RecordHandler {
	raw, isGeneric, err := rr.GenericRData()
	switch {
	case err != nil:
		return nil
	case isGeneric:
		return handlerFromGeneric(rr, factory, raw)
	default:
		return factory(rr, rr.Value)
	}
}

// WireHeader appends `owner_name(wire) + type(uint16) + class(uint16)` to b.
//
// Returns an error only if domain-name encoding fails (e.g. an oversized
// label or name).
func (rr *ResourceRecord) WireHeader(b *wire.Builder) error {
	name, err := wire.DomainNameToWire(rr.Label)
	if err != nil {
		return err
	}
	b.AppendBytes(name)
	b.AppendUint16(rr.Type)
	b.AppendUint16(rr.Class)
	return nil
}

// WireBody appends `rdlength(uint16) + rdata` to b. If a registered
// handler exists it is delegated to; otherwise the built-in encoders for
// A / NS / CNAME / SOA / PTR / DNAME / MX / TXT / AAAA / SRV / CAA are used.
//
// A value in RFC 3597 generic form is written verbatim for any type,
// ahead of any handler, so its octets never pass through a re-encoding.
//
// For types without a built-in or registered encoder, a record built
// with [NewResourceRecordWithRData] writes the octets it was received
// as; for any other record the call is a no-op.
//
// The encoders write the names of the types in RFC 4034 §6.2 in
// lowercase, but octets written as they are can hold such a name in the
// letter case received (RP, NAPTR, AFSDB, …). The canonical form, which
// an RRSIG covers, is made where a signature is made or checked
// (dnssec.Zone.CreateDigestTarget).
//
// Returns [ErrRDataFormat] when an encoder recognises the type but the
// value is malformed, and [ErrPresentationFormat] for malformed generic
// RDATA.
//
// The handler comes from the default registry; [ResourceRecord.WireBodyWith]
// takes the registry explicitly.
func (rr *ResourceRecord) WireBody(b *wire.Builder) error {
	return rr.WireBodyWith(defaultRegistry, b)
}

// WireBodyWith is [ResourceRecord.WireBody] with the handler taken from
// reg (nil means [DefaultRegistry]) through [ResourceRecord.HandlerFrom].
func (rr *ResourceRecord) WireBodyWith(reg *Registry, b *wire.Builder) error {
	raw, isGeneric, err := rr.GenericRData()
	if err != nil {
		return err
	}
	if isGeneric {
		writeWireGeneric(b, raw)
		return nil
	}
	if h := rr.HandlerFrom(reg); h != nil {
		return h.WireBody(b)
	}
	if reg.orDefault().Lookup(rr.Type) != nil && rr.rdata == nil {
		// The registry knows the type but its factory rejected the value
		// (a DNSKEY without key data, a DS without digest, …): writing
		// nothing would make an empty RDATA out of it. UF-013.
		return fmt.Errorf("%w: %s value does not parse: %q", ErrRDataFormat, types.RRTypeName(rr.Type), rr.Value)
	}
	switch rr.Type {
	case types.TypeA:
		return writeWireA(b, rr.Value)
	case types.TypeNS, types.TypeCNAME, types.TypePTR, types.TypeDNAME:
		return writeWireSingleName(b, rr.Value)
	case types.TypeSOA:
		return writeWireSOA(b, rr.Value)
	case types.TypeMX:
		return writeWireMX(b, rr.Value)
	case types.TypeTXT:
		return writeWireTXT(b, rr.Value)
	case types.TypeAAAA:
		return writeWireAAAA(b, rr.Value)
	case types.TypeSRV:
		return writeWireSRV(b, rr.Value)
	case types.TypeCAA:
		return writeWireCAA(b, rr.Value)
	}
	if rr.rdata != nil {
		writeWireGeneric(b, rr.rdata)
	}
	return nil
}

// String formats the RR in presentation form: "label ttl class type value".
// Equivalent to TS's to_string().
func (rr *ResourceRecord) String() string {
	return fmt.Sprintf("%s %d %s %s %s", rr.Label, rr.TTL,
		types.RRClassName(rr.Class), types.RRTypeName(rr.Type), rr.Value)
}

// --------------------------------------------------------------------
// Built-in RDATA encoders.
// --------------------------------------------------------------------

func writeWireA(b *wire.Builder, value string) error {
	v4 := parseIPv4(strings.TrimSpace(value))
	if v4 == nil {
		return fmt.Errorf("%w: invalid A address %q", ErrRDataFormat, value)
	}
	b.AppendUint16(4)
	b.AppendBytes(v4)
	return nil
}

// parseIPv4 returns the octets of an IPv4 address in dotted decimal, or nil.
// An IPv4-mapped IPv6 address, which [net.IP.To4] takes for one, is none.
func parseIPv4(s string) net.IP {
	if strings.Contains(s, ":") {
		return nil
	}
	return net.ParseIP(s).To4()
}

func writeWireAAAA(b *wire.Builder, value string) error {
	field := firstField(value)
	ip := net.ParseIP(field)
	if ip == nil || !strings.Contains(field, ":") {
		// Without a colon it is an IPv4 address, which ParseIP reads too.
		return fmt.Errorf("%w: invalid AAAA address %q", ErrRDataFormat, value)
	}
	b.AppendUint16(net.IPv6len)
	b.AppendBytes(ip.To16())
	return nil
}

// writeWireSingleName encodes the wire form of an RR whose RDATA is a
// single uncompressed domain name: NS / CNAME / PTR / DNAME (RFC 1035
// §§3.3.11, 3.3.1, 3.3.12 and RFC 6672 §2.1, all the same shape).
func writeWireSingleName(b *wire.Builder, value string) error {
	name := firstField(value)
	if name == "" {
		return fmt.Errorf("%w: missing domain name", ErrRDataFormat)
	}
	wn, err := wire.DomainNameToWire(name)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRDataFormat, err)
	}
	b.AppendUint16(uint16(len(wn)))
	b.AppendBytes(wn)
	return nil
}

var soaRE = regexp.MustCompile(`^(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)(?:\s|$)`)

func writeWireSOA(b *wire.Builder, value string) error {
	m := soaRE.FindStringSubmatch(value)
	if m == nil {
		return fmt.Errorf("%w: malformed SOA rdata %q", ErrRDataFormat, value)
	}
	mname, err := wire.DomainNameToWire(m[1])
	if err != nil {
		return fmt.Errorf("%w: SOA mname: %v", ErrRDataFormat, err)
	}
	rname, err := wire.DomainNameToWire(m[2])
	if err != nil {
		return fmt.Errorf("%w: SOA rname: %v", ErrRDataFormat, err)
	}
	numbers, err := rdataUints(m[3:], 32, "SOA serial", "SOA refresh", "SOA retry", "SOA expire", "SOA minimum")
	if err != nil {
		return err
	}
	rdlen := len(mname) + len(rname) + 4*len(numbers)
	b.AppendUint16(uint16(rdlen))
	b.AppendBytes(mname)
	b.AppendBytes(rname)
	for _, n := range numbers {
		b.AppendUint32(uint32(n))
	}
	return nil
}

// rdataUints reads digits as the fields of the given width named what. A
// number that the field does not hold is [ErrRDataFormat]: it would be
// written as another one (UF-049).
func rdataUints(digits []string, bits int, what ...string) ([]uint64, error) {
	numbers := make([]uint64, len(what))
	for i, name := range what {
		n, err := strconv.ParseUint(digits[i], 10, bits)
		if err != nil {
			return nil, fmt.Errorf("%w: %s %q is not a number of %d bits", ErrRDataFormat, name, digits[i], bits)
		}
		numbers[i] = n
	}
	return numbers, nil
}

var mxRE = regexp.MustCompile(`^(\d+)\s+(\S+)`)

func writeWireMX(b *wire.Builder, value string) error {
	m := mxRE.FindStringSubmatch(value)
	if m == nil {
		return fmt.Errorf("%w: malformed MX rdata %q", ErrRDataFormat, value)
	}
	numbers, err := rdataUints(m[1:], 16, "MX preference")
	if err != nil {
		return err
	}
	exch, err := wire.DomainNameToWire(m[2])
	if err != nil {
		return fmt.Errorf("%w: MX exchange: %v", ErrRDataFormat, err)
	}
	b.AppendUint16(uint16(2 + len(exch)))
	b.AppendUint16(uint16(numbers[0]))
	b.AppendBytes(exch)
	return nil
}

var srvRE = regexp.MustCompile(`^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)`)

func writeWireSRV(b *wire.Builder, value string) error {
	m := srvRE.FindStringSubmatch(value)
	if m == nil {
		return fmt.Errorf("%w: malformed SRV rdata %q", ErrRDataFormat, value)
	}
	numbers, err := rdataUints(m[1:], 16, "SRV priority", "SRV weight", "SRV port")
	if err != nil {
		return err
	}
	target, err := wire.DomainNameToWire(m[4])
	if err != nil {
		return fmt.Errorf("%w: SRV target: %v", ErrRDataFormat, err)
	}
	b.AppendUint16(uint16(6 + len(target)))
	for _, n := range numbers {
		b.AppendUint16(uint16(n))
	}
	b.AppendBytes(target)
	return nil
}

var caaRE = regexp.MustCompile(`^(\d+)\s+(\S+)\s+(.*)$`)

// writeWireCAA encodes "<flags> <tag> <value>"; the value is one
// character-string, quoted or bare, with the same escapes as TXT.
func writeWireCAA(b *wire.Builder, value string) error {
	m := caaRE.FindStringSubmatch(value)
	if m == nil {
		return fmt.Errorf("%w: malformed CAA rdata %q", ErrRDataFormat, value)
	}
	flags, err := rdataUints(m[1:], 8, "CAA flags")
	if err != nil {
		return err
	}
	tag := []byte(m[2])
	if slices.ContainsFunc(tag, func(c byte) bool { return c > unicode.MaxASCII }) {
		return fmt.Errorf("%w: CAA tag %q has a character outside ASCII", ErrRDataFormat, m[2])
	}
	strs, err := parseTXTValue(m[3])
	if err != nil {
		return err
	}
	if len(strs) != 1 {
		return fmt.Errorf("%w: CAA value is not one character-string: %q", ErrRDataFormat, value)
	}
	val := []byte(strs[0])
	b.AppendUint16(uint16(2 + len(tag) + len(val)))
	b.AppendUint8(uint8(flags[0]))
	b.AppendUint8(uint8(len(tag)))
	b.AppendBytes(tag)
	b.AppendBytes(val)
	return nil
}

// writeWireTXT encodes one or more character-strings, each prefixed by a
// length byte and broken at 255-byte boundaries. Matches RFC 1035 §3.3.14.
func writeWireTXT(b *wire.Builder, value string) error {
	strs, err := parseTXTValue(value)
	if err != nil {
		return err
	}
	type chunk struct{ body []byte }
	var chunks []chunk
	total := 0
	emit := func(p []byte) {
		chunks = append(chunks, chunk{body: p})
		total += 1 + len(p)
	}
	if len(strs) == 0 {
		emit(nil)
	}
	for _, s := range strs {
		bs := []byte(s)
		if len(bs) == 0 {
			emit(nil)
			continue
		}
		for off := 0; off < len(bs); off += 255 {
			end := min(off+255, len(bs))
			emit(bs[off:end])
		}
	}
	b.AppendUint16(uint16(total))
	for _, c := range chunks {
		b.AppendUint8(uint8(len(c.body)))
		b.AppendBytes(c.body)
	}
	return nil
}

// parseTXTValue tokenises a TXT presentation value into individual
// character-strings: quoted strings and bare whitespace-delimited
// tokens, both with RFC 1035 §5.1 escapes (\DDD is one octet, \X is X).
// Matches the TS implementation. A \DDD above 255 is an error.
func parseTXTValue(value string) ([]string, error) {
	var out []string
	i, n := 0, len(value)
	for i < n {
		for i < n && isTXTSpace(value[i]) {
			i++
		}
		if i >= n {
			break
		}
		quoted := value[i] == '"'
		if quoted {
			i++
		}
		var sb strings.Builder
		for i < n {
			c := value[i]
			if (quoted && c == '"') || (!quoted && isTXTSpace(c)) {
				break
			}
			if c != '\\' || i+1 >= n {
				sb.WriteByte(c)
				i++
				continue
			}
			octet, width, err := parseTXTEscape(value[i+1:])
			if err != nil {
				return nil, err
			}
			sb.WriteByte(octet)
			i += 1 + width
		}
		if quoted && i < n {
			i++ // closing quote
		}
		out = append(out, sb.String())
	}
	return out, nil
}

func isTXTSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// parseTXTEscape decodes the escape after a backslash: three decimal
// digits are one octet (\DDD), anything else is taken literally.
// Returns the octet and the number of characters consumed.
func parseTXTEscape(s string) (byte, int, error) {
	if len(s) >= 3 && isDigit(s[0]) && isDigit(s[1]) && isDigit(s[2]) {
		v := int(s[0]-'0')*100 + int(s[1]-'0')*10 + int(s[2]-'0')
		if v > 255 {
			return 0, 0, fmt.Errorf("%w: \\%s is not an octet", ErrRDataFormat, s[:3])
		}
		return byte(v), 3, nil
	}
	return s[0], 1, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// firstField returns the first whitespace-delimited token of s, trimmed.
func firstField(s string) string {
	for f := range strings.FieldsSeq(s) {
		return f
	}
	return ""
}
