package zone

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/shigeya/dnsdata-go/wire"
)

// LOC is the RR handler for LOC (RFC 1876).
//
// Wire format (§2): fixed 16 octets — VERSION(1) + SIZE(1) +
// HORIZ_PRE(1) + VERT_PRE(1) + LATITUDE(4) + LONGITUDE(4) + ALTITUDE(4).
//
// Latitude and Longitude are uint32 in thousandths of arc-seconds offset
// from the equator / prime meridian (2^31 = origin). Altitude is uint32
// in centimetres offset by 10,000,000 (=100,000 m below WGS-84).
//
// SIZE / HORIZ_PRE / VERT_PRE each encode `mantissa * 10^exponent`
// centimetres in a single octet (high nibble = mantissa, low nibble =
// exponent).
//
// Presentation format (§3):
//
//	d1 [m1 [s1.frac]] {N|S} d2 [m2 [s2.frac]] {E|W} alt[m]
//	  [siz[m] [hp[m] [vp[m]]]]
type LOC struct {
	rr *ResourceRecord

	Version   uint8
	Size      uint8 // encoded byte
	HorizPre  uint8 // encoded byte
	VertPre   uint8 // encoded byte
	Latitude  uint32
	Longitude uint32
	Altitude  uint32
}

const (
	locEquator   = 1 << 31  // 2^31 — origin of LAT / LON axes
	locAltOffset = 10000000 // 100,000 m in centimetres
	// locMaxPrecision is the largest size or precision in centimetres,
	// 90,000,000.00 m (RFC 1876 §3).
	locMaxPrecision = 9e9
)

// ParseLOC constructs a LOC handler from RR presentation form. Returns
// [ErrPresentationFormat] when the value cannot be parsed.
func ParseLOC(rr *ResourceRecord, value string) (*LOC, error) {
	tokens := strings.Fields(strings.TrimSpace(value))
	idx := 0

	lat, consumed, err := parseLOCCoordinate(tokens, idx, "N", "S")
	if err != nil {
		return nil, fmt.Errorf("%w: LOC latitude: %v", ErrPresentationFormat, err)
	}
	idx += consumed

	lon, consumed, err := parseLOCCoordinate(tokens, idx, "E", "W")
	if err != nil {
		return nil, fmt.Errorf("%w: LOC longitude: %v", ErrPresentationFormat, err)
	}
	idx += consumed

	if idx >= len(tokens) {
		return nil, fmt.Errorf("%w: LOC: missing altitude in %q", ErrPresentationFormat, value)
	}
	altMeters, err := parseLOCMeters(tokens[idx])
	if err != nil {
		return nil, fmt.Errorf("%w: LOC altitude %q: %v", ErrPresentationFormat, tokens[idx], err)
	}
	idx++
	altitude, err := locUint32(math.Round(altMeters*100) + locAltOffset)
	if err != nil {
		return nil, fmt.Errorf("%w: LOC altitude %q: %v", ErrPresentationFormat, tokens[idx-1], err)
	}

	// The size, horiz_pre and vert_pre, by default 1 m, 10000 m and 10 m
	// (RFC 1876 §3).
	precisions := [3]uint8{0x12, 0x16, 0x13}
	for i, what := range []string{"size", "horiz_pre", "vert_pre"} {
		if idx+i >= len(tokens) {
			break
		}
		if precisions[i], err = parseLOCPrecision(tokens[idx+i]); err != nil {
			return nil, fmt.Errorf("%w: LOC %s %q: %v", ErrPresentationFormat, what, tokens[idx+i], err)
		}
	}

	return &LOC{
		rr:        rr,
		Version:   0,
		Size:      precisions[0],
		HorizPre:  precisions[1],
		VertPre:   precisions[2],
		Latitude:  lat,
		Longitude: lon,
		Altitude:  altitude,
	}, nil
}

// locUint32 returns the whole number f as a 32-bit field. The range is
// checked before the conversion: Go leaves the result of converting a
// number that does not fit to the architecture (UF-050).
func locUint32(f float64) (uint32, error) {
	if f < 0 || f > math.MaxUint32 {
		return 0, errors.New("out of range")
	}
	return uint32(f), nil
}

// WireBody emits the fixed 16-octet RDATA.
func (l *LOC) WireBody(b *wire.Builder) error {
	b.AppendUint16(16)
	b.AppendUint8(l.Version)
	b.AppendUint8(l.Size)
	b.AppendUint8(l.HorizPre)
	b.AppendUint8(l.VertPre)
	b.AppendUint32(l.Latitude)
	b.AppendUint32(l.Longitude)
	b.AppendUint32(l.Altitude)
	return nil
}

// Clone returns a copy of l. All fields are value types so no deep copy
// is needed.
func (l *LOC) Clone() RecordHandler {
	cp := *l
	return &cp
}

// locFactory adapts [ParseLOC] into [HandlerFactory]. Returns nil on
// parse failure so the zone parser falls back to keeping the value as
// text (TS parity).
func locFactory(rr *ResourceRecord, value string) RecordHandler {
	h, err := ParseLOC(rr, value)
	if err != nil {
		return nil
	}
	return h
}

// parseLOCCoordinate consumes `d [m [s.frac]] {posChar|negChar}` from
// tokens starting at startIdx. Returns the encoded uint32 (offset from
// 2^31) along with the number of tokens consumed.
//
// Mirrors the TS parser: degrees-only, degrees-minutes, and
// degrees-minutes-seconds forms are accepted; seconds may be fractional.
func parseLOCCoordinate(tokens []string, startIdx int, posChar, negChar string) (uint32, int, error) {
	idx := startIdx
	if idx >= len(tokens) {
		return 0, 0, fmt.Errorf("missing degrees")
	}
	degrees, err := strconv.ParseUint(tokens[idx], 10, 16)
	if err != nil {
		return 0, 0, fmt.Errorf("degrees %q: %v", tokens[idx], err)
	}
	idx++

	var minutes uint64
	var seconds float64
	// Optional minutes.
	if idx < len(tokens) && tokens[idx] != posChar && tokens[idx] != negChar {
		m, err := strconv.ParseUint(tokens[idx], 10, 16)
		if err == nil {
			minutes = m
			idx++
			// Optional seconds (may be fractional).
			if idx < len(tokens) && tokens[idx] != posChar && tokens[idx] != negChar {
				s, err := parseLOCDecimal(tokens[idx])
				if err == nil {
					seconds = s
					idx++
				}
			}
		}
	}

	if idx >= len(tokens) {
		return 0, 0, fmt.Errorf("missing direction indicator (%s or %s)", posChar, negChar)
	}
	dir := tokens[idx]
	idx++
	positive := dir == posChar
	if !positive && dir != negChar {
		return 0, 0, fmt.Errorf("expected %s or %s, got %q", posChar, negChar, dir)
	}

	// (deg*3600 + min*60 + sec) * 1000 — thousandths of an arc-second.
	totalMs := math.Round((float64(degrees)*3600 + float64(minutes)*60 + seconds) * 1000)
	if !positive {
		totalMs = -totalMs
	}
	coordinate, err := locUint32(locEquator + totalMs)
	if err != nil {
		return 0, 0, fmt.Errorf("coordinate %v", err)
	}
	return coordinate, idx - startIdx, nil
}

// locDecimalRE is a number as RFC 1876 §3 writes it. [strconv.ParseFloat]
// also reads "nan", "inf", exponents and hexadecimal.
var locDecimalRE = regexp.MustCompile(`^[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)$`)

func parseLOCDecimal(s string) (float64, error) {
	if !locDecimalRE.MatchString(s) {
		return 0, errors.New("not a decimal number")
	}
	return strconv.ParseFloat(s, 64)
}

// parseLOCMeters parses an altitude / size / precision value, accepting
// an optional trailing 'm' suffix (e.g. "30m" or "100").
func parseLOCMeters(s string) (float64, error) {
	return parseLOCDecimal(strings.TrimSuffix(s, "m"))
}

// parseLOCPrecision reads a size or precision in metres and encodes it as an
// RFC 1876 §2 mantissa-exponent byte: `(mantissa<<4) | exponent` where the
// value represents `mantissa * 10^exponent` centimetres. It fails for a
// value below 0 or above 90,000,000.00 m, which the byte does not hold.
func parseLOCPrecision(s string) (uint8, error) {
	meters, err := parseLOCMeters(s)
	if err != nil {
		return 0, err
	}
	cm := math.Round(meters * 100)
	if cm < 0 || cm > locMaxPrecision {
		return 0, errors.New("out of range")
	}
	exp := uint8(0)
	for cm >= 10 {
		cm = math.Round(cm / 10)
		exp++
	}
	return uint8(cm)<<4 | exp, nil
}
