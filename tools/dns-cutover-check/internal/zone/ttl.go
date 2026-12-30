package zone

import (
	"errors"
	"strconv"
	"strings"
)

// MaxTTL is the largest TTL allowed by RFC 2181 8 (2^31 - 1).
const MaxTTL = 1<<31 - 1

var errTTL = errors.New("invalid TTL")

// ParseTTL parses a TTL or SOA timer: plain seconds or the BIND unit form
// (1w2d3h4m5s, case-insensitive; a trailing number without a unit counts as
// seconds). The value must not exceed MaxTTL.
func ParseTTL(s string) (uint32, error) {
	if s == "" {
		return 0, errTTL
	}
	if isAllDigits(s) {
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil || v > MaxTTL {
			return 0, errTTL
		}
		return uint32(v), nil
	}
	var total uint64
	num := ""
	units := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			num += string(c)
			continue
		}
		if num == "" {
			return 0, errTTL
		}
		var mult uint64
		switch c | 0x20 {
		case 'w':
			mult = 604800
		case 'd':
			mult = 86400
		case 'h':
			mult = 3600
		case 'm':
			mult = 60
		case 's':
			mult = 1
		default:
			return 0, errTTL
		}
		v, err := strconv.ParseUint(num, 10, 32)
		if err != nil {
			return 0, errTTL
		}
		total += v * mult
		if total > MaxTTL {
			return 0, errTTL
		}
		num = ""
		units++
	}
	if num != "" {
		v, err := strconv.ParseUint(num, 10, 32)
		if err != nil {
			return 0, errTTL
		}
		total += v
	}
	if units == 0 || total > MaxTTL {
		return 0, errTTL
	}
	return uint32(total), nil
}

// looksLikeTTL reports whether a field is a TTL rather than a class or type.
func looksLikeTTL(s string) bool {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return false
	}
	return !strings.ContainsAny(s, ".:")
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// FormatTTL renders seconds in a compact human form (1d2h, 300s).
func FormatTTL(v uint32) string {
	if v == 0 {
		return "0s"
	}
	var b strings.Builder
	for _, u := range []struct {
		n uint32
		s string
	}{{604800, "w"}, {86400, "d"}, {3600, "h"}, {60, "m"}, {1, "s"}} {
		if v >= u.n {
			b.WriteString(strconv.FormatUint(uint64(v/u.n), 10))
			b.WriteString(u.s)
			v %= u.n
		}
	}
	return b.String()
}
