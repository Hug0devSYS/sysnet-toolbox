// Package spf parses SPF records (RFC 7208) and walks the include/redirect
// tree of a domain to count the DNS-querying terms against the limits of
// RFC 7208 section 4.6.4 (10 lookups, 2 void lookups).
package spf

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Term is a mechanism or a modifier.
type Term struct {
	// Qualifier is one of '+', '-', '~', '?' for mechanisms, 0 for modifiers.
	Qualifier byte
	// Name is the lowercase mechanism or modifier name.
	Name string
	// Arg is the domain-spec / network argument without the CIDR suffix.
	Arg string
	// Prefix4 and Prefix6 are the CIDR lengths (-1 when absent).
	Prefix4, Prefix6 int
	// Modifier is true for name=value terms.
	Modifier bool
	// HasMacro is true when Arg contains macros that cannot be expanded
	// without an actual SMTP transaction.
	HasMacro bool
	Raw      string
}

// Counts reports whether the term causes DNS lookups that count towards
// the limit of 10 (RFC 7208 section 4.6.4).
func (t Term) Counts() bool {
	if t.Modifier {
		return t.Name == "redirect"
	}
	switch t.Name {
	case "include", "a", "mx", "ptr", "exists":
		return true
	}
	return false
}

// Record is a parsed SPF record.
type Record struct {
	Terms    []Term
	Redirect *Term
	Exp      *Term
}

// IsSPF reports whether a TXT string is an SPF record: "v=spf1" followed by
// a space or the end of the string (case-insensitive, RFC 7208 4.5).
func IsSPF(txt string) bool {
	if len(txt) < 6 || !strings.EqualFold(txt[:6], "v=spf1") {
		return false
	}
	return len(txt) == 6 || txt[6] == ' '
}

// Parse parses an SPF record. Any error is a permerror (RFC 7208 4.6).
func Parse(txt string) (*Record, error) {
	if !IsSPF(txt) {
		return nil, errors.New("record does not start with \"v=spf1\"")
	}
	rec := &Record{}
	for _, raw := range strings.Split(txt[6:], " ") {
		if raw == "" {
			continue // 1*SP between terms
		}
		t, err := parseTerm(raw)
		if err != nil {
			return nil, fmt.Errorf("term %q: %w", raw, err)
		}
		if t.Modifier {
			switch t.Name {
			case "redirect":
				if rec.Redirect != nil {
					return nil, errors.New("more than one redirect modifier")
				}
				rec.Redirect = &t
			case "exp":
				if rec.Exp != nil {
					return nil, errors.New("more than one exp modifier")
				}
				rec.Exp = &t
			}
		}
		rec.Terms = append(rec.Terms, t)
	}
	return rec, nil
}

func parseTerm(raw string) (Term, error) {
	t := Term{Raw: raw, Prefix4: -1, Prefix6: -1}
	// A modifier is name "=" macro-string where name = ALPHA *( ALPHA /
	// DIGIT / "-" / "_" / "." ). A mechanism never contains "=" before a
	// ":" or "/".
	if i := strings.IndexByte(raw, '='); i > 0 && isModifierName(raw[:i]) {
		cut := strings.IndexAny(raw, ":/")
		if cut < 0 || cut > i {
			t.Modifier = true
			t.Name = strings.ToLower(raw[:i])
			t.Arg = raw[i+1:]
			macro, err := checkMacroString(t.Arg, t.Name == "exp")
			if err != nil {
				return t, err
			}
			t.HasMacro = macro
			if t.Name == "redirect" || t.Name == "exp" {
				if err := checkDomainSpec(t.Arg, macro); err != nil {
					return t, err
				}
			}
			return t, nil
		}
	}
	t.Qualifier = '+'
	body := raw
	switch raw[0] {
	case '+', '-', '~', '?':
		t.Qualifier = raw[0]
		body = raw[1:]
	}
	name := body
	rest := ""
	if i := strings.IndexAny(body, ":/"); i >= 0 {
		name, rest = body[:i], body[i:]
	}
	t.Name = strings.ToLower(name)
	switch t.Name {
	case "all":
		if rest != "" {
			return t, errors.New("\"all\" takes no argument")
		}
	case "include", "exists":
		if !strings.HasPrefix(rest, ":") || len(rest) < 2 {
			return t, fmt.Errorf("%q requires a domain", t.Name)
		}
		return withDomain(t, rest[1:])
	case "a", "mx":
		// The CIDR suffix starts at the first '/' after the last macro
		// ('/' is also a macro delimiter).
		dom, cidr := rest, ""
		start := strings.LastIndexByte(rest, '}') + 1
		if i := strings.IndexByte(rest[start:], '/'); i >= 0 {
			dom, cidr = rest[:start+i], rest[start+i:]
		}
		if err := parseDualCIDR(&t, cidr); err != nil {
			return t, err
		}
		if dom != "" {
			if dom == ":" {
				return t, errors.New("empty domain-spec")
			}
			return withDomain(t, dom[1:])
		}
	case "ptr":
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || len(rest) < 2 {
				return t, errors.New("invalid ptr argument")
			}
			return withDomain(t, rest[1:])
		}
	case "ip4", "ip6":
		if !strings.HasPrefix(rest, ":") {
			return t, fmt.Errorf("%q requires an address", t.Name)
		}
		return parseIP(t, rest[1:])
	default:
		return t, fmt.Errorf("unknown mechanism %q", t.Name)
	}
	return t, nil
}

func isModifierName(s string) bool {
	if s == "" || !isAlpha(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isAlpha(c) && !isDigit(c) && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func withDomain(t Term, dom string) (Term, error) {
	macro, err := checkMacroString(dom, false)
	if err != nil {
		return t, err
	}
	if err := checkDomainSpec(dom, macro); err != nil {
		return t, err
	}
	t.Arg, t.HasMacro = dom, macro
	return t, nil
}

func parseDualCIDR(t *Term, s string) error {
	if s == "" {
		return nil
	}
	v4, v6 := s, ""
	if i := strings.Index(s, "//"); i >= 0 {
		v4, v6 = s[:i], s[i+1:]
	}
	if v4 != "" {
		n, err := cidrLen(v4, 32)
		if err != nil {
			return err
		}
		t.Prefix4 = n
	}
	if v6 != "" {
		n, err := cidrLen(v6, 128)
		if err != nil {
			return err
		}
		t.Prefix6 = n
	}
	return nil
}

func cidrLen(s string, max int) (int, error) {
	if len(s) < 2 || s[0] != '/' {
		return 0, fmt.Errorf("invalid CIDR length %q", s)
	}
	d := s[1:]
	// RFC 7208: no leading zeros.
	if (len(d) > 1 && d[0] == '0') || strings.TrimLeft(d, "0123456789") != "" {
		return 0, fmt.Errorf("invalid CIDR length %q", s)
	}
	n, err := strconv.Atoi(d)
	if err != nil || n > max {
		return 0, fmt.Errorf("invalid CIDR length %q", s)
	}
	return n, nil
}

func parseIP(t Term, s string) (Term, error) {
	addr, cidr := s, ""
	if i := strings.IndexByte(s, '/'); i >= 0 {
		addr, cidr = s[:i], s[i:]
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil || ip.Zone() != "" {
		return t, fmt.Errorf("invalid address %q", addr)
	}
	if t.Name == "ip4" && !ip.Is4() {
		return t, fmt.Errorf("ip4 with non-IPv4 address %q", addr)
	}
	if t.Name == "ip6" && (!ip.Is6() || ip.Is4In6()) {
		return t, fmt.Errorf("ip6 with non-IPv6 address %q", addr)
	}
	max := 32
	if t.Name == "ip6" {
		max = 128
	}
	n := max
	if cidr != "" {
		if n, err = cidrLen(cidr, max); err != nil {
			return t, err
		}
	}
	if t.Name == "ip4" {
		t.Prefix4 = n
	} else {
		t.Prefix6 = n
	}
	t.Arg = addr
	return t, nil
}

// Prefix returns the network of an ip4/ip6 mechanism.
func (t Term) Prefix() (netip.Prefix, bool) {
	ip, err := netip.ParseAddr(t.Arg)
	if err != nil {
		return netip.Prefix{}, false
	}
	bits := t.Prefix4
	if t.Name == "ip6" {
		bits = t.Prefix6
	}
	p, err := ip.Prefix(bits)
	return p, err == nil
}

// checkMacroString validates macro syntax (RFC 7208 section 7.1) and
// reports whether s contains a macro-expand other than the literal
// escapes %%, %_ and %-.
func checkMacroString(s string, exp bool) (bool, error) {
	macro := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e {
			return false, fmt.Errorf("invalid character %q", c)
		}
		if c != '%' {
			continue
		}
		if i+1 >= len(s) {
			return false, errors.New("dangling '%'")
		}
		switch s[i+1] {
		case '%', '_', '-':
			i++
			continue
		case '{':
		default:
			return false, fmt.Errorf("invalid macro %q", s[i:i+2])
		}
		end := strings.IndexByte(s[i:], '}')
		if end < 0 {
			return false, errors.New("unterminated macro")
		}
		body := strings.ToLower(s[i+2 : i+end])
		if body == "" {
			return false, errors.New("empty macro")
		}
		letter := body[0]
		if !strings.ContainsRune("slodiphv", rune(letter)) && !(exp && strings.ContainsRune("crt", rune(letter))) {
			return false, fmt.Errorf("invalid macro letter %q", letter)
		}
		j := 1
		for j < len(body) && isDigit(body[j]) {
			j++
		}
		if j < len(body) && body[j] == 'r' {
			j++
		}
		for ; j < len(body); j++ {
			if !strings.ContainsRune(".-+,/_=", rune(body[j])) {
				return false, fmt.Errorf("invalid macro %q", s[i:i+end+1])
			}
		}
		macro = true
		i += end
	}
	return macro, nil
}

// checkDomainSpec validates a domain-spec without macros: at least two
// labels, each 1-63 octets, and a top label that is not all-numeric.
func checkDomainSpec(s string, macro bool) error {
	if macro {
		return nil // the end of a macro-expand is a valid domain-end
	}
	d := strings.TrimSuffix(s, ".")
	if len(d) > 253 {
		return fmt.Errorf("domain %q too long", s)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return fmt.Errorf("domain %q must have at least two labels", s)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return fmt.Errorf("invalid label in domain %q", s)
		}
	}
	top := labels[len(labels)-1]
	hasAlpha := false
	for i := 0; i < len(top); i++ {
		c := top[i]
		switch {
		case isAlpha(c):
			hasAlpha = true
		case isDigit(c) || c == '-':
		default:
			return fmt.Errorf("invalid top label in domain %q", s)
		}
	}
	if !hasAlpha || top[0] == '-' || top[len(top)-1] == '-' {
		return fmt.Errorf("invalid top label in domain %q", s)
	}
	return nil
}

func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
