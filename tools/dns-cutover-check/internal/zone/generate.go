package zone

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnsname"
)

// generate expands a BIND $GENERATE directive:
//
//	$GENERATE start-stop[/step] lhs [ttl] [class] type rhs
//
// "$" is replaced by the iterator, "${offset[,width[,base]]}" formats it
// (base d, o, x, X, n or N), "\$" is a literal dollar sign.
func (p *parser) generate(file string, ll logicalLine, origin dnsname.Name, owner **dnsname.Name) {
	t := ll.tokens
	if len(t) < 5 {
		p.errorf(file, ll.line, "$GENERATE needs a range, an owner template, a type and an RDATA template")
		return
	}
	start, stop, step, err := parseRange(t[1].text)
	if err != nil {
		p.errorf(file, ll.line, "$GENERATE: %v", err)
		return
	}
	if (stop-start)/step+1 > p.opts.MaxGenerate {
		p.errorf(file, ll.line, "$GENERATE range produces more than %d records", p.opts.MaxGenerate)
		return
	}
	lhs := t[2].text
	i := 3
	rr0, ok := p.header(file, ll.line, t, &i, true)
	if !ok {
		return
	}
	if i >= len(t) {
		p.errorf(file, ll.line, "$GENERATE without RDATA template")
		return
	}
	rhs := t[i:]
	ign := p.ignores(ll)
	for v := start; v <= stop; v += step {
		on, err := substitute(lhs, v)
		if err != nil {
			p.errorf(file, ll.line, "$GENERATE owner template: %v", err)
			return
		}
		own, rel, err := dnsname.Parse(on, origin)
		if err != nil {
			p.errorf(file, ll.line, "$GENERATE: invalid owner %q: %v", on, err)
			return
		}
		fields := make([]token, len(rhs))
		for k, f := range rhs {
			s, err := substitute(f.text, v)
			if err != nil {
				p.errorf(file, ll.line, "$GENERATE RDATA template: %v", err)
				return
			}
			fields[k] = token{text: s, quoted: f.quoted, line: f.line}
		}
		rr := *rr0
		rr.Owner, rr.OwnerRel, rr.Ignore, rr.Generated = own, rel, ign, true
		n := len(p.res.Errors)
		p.finish(file, ll.line, &rr, fields, origin)
		if len(p.res.Errors) > n || p.stop {
			return // one error per directive is enough
		}
		o := own
		*owner = &o
	}
}

func parseRange(s string) (start, stop, step int, err error) {
	step = 1
	if k := strings.IndexByte(s, '/'); k >= 0 {
		step, err = strconv.Atoi(s[k+1:])
		if err != nil || step <= 0 {
			return 0, 0, 0, fmt.Errorf("invalid step in range %q", s)
		}
		s = s[:k]
	}
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, 0, fmt.Errorf("invalid range %q (want start-stop[/step])", s)
	}
	start, err1 := strconv.Atoi(a)
	stop, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil || start < 0 || stop < start || stop > 1<<31 {
		return 0, 0, 0, fmt.Errorf("invalid range %q", s)
	}
	return start, stop, step, nil
}

func substitute(tmpl string, v int) (string, error) {
	var b strings.Builder
	for i := 0; i < len(tmpl); i++ {
		c := tmpl[i]
		switch {
		case c == '\\' && i+1 < len(tmpl):
			if tmpl[i+1] == '$' {
				b.WriteByte('$')
			} else {
				b.WriteByte(c)
				b.WriteByte(tmpl[i+1])
			}
			i++
		case c == '$' && i+1 < len(tmpl) && tmpl[i+1] == '{':
			end := strings.IndexByte(tmpl[i:], '}')
			if end < 0 {
				return "", errors.New("unterminated ${...}")
			}
			s, err := modifier(tmpl[i+2:i+end], v)
			if err != nil {
				return "", err
			}
			b.WriteString(s)
			i += end
		case c == '$':
			b.WriteString(strconv.Itoa(v))
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), nil
}

func modifier(spec string, v int) (string, error) {
	parts := strings.Split(spec, ",")
	if len(parts) > 3 {
		return "", fmt.Errorf("invalid modifier ${%s}", spec)
	}
	off, width, base := 0, 0, "d"
	var err error
	if parts[0] != "" {
		if off, err = strconv.Atoi(parts[0]); err != nil {
			return "", fmt.Errorf("invalid offset in ${%s}", spec)
		}
	}
	if len(parts) > 1 {
		if width, err = strconv.Atoi(parts[1]); err != nil || width < 0 || width > 255 {
			return "", fmt.Errorf("invalid width in ${%s}", spec)
		}
	}
	if len(parts) > 2 {
		base = parts[2]
	}
	n := v + off
	if n < 0 {
		return "", fmt.Errorf("${%s} gives a negative value", spec)
	}
	switch base {
	case "d":
		return fmt.Sprintf("%0*d", width, n), nil
	case "o":
		return fmt.Sprintf("%0*o", width, n), nil
	case "x":
		return fmt.Sprintf("%0*x", width, n), nil
	case "X":
		return fmt.Sprintf("%0*X", width, n), nil
	case "n", "N":
		h := fmt.Sprintf("%x", n)
		if base == "N" {
			h = strings.ToUpper(h)
		}
		if width == 0 {
			width = len(h)
		}
		for len(h) < width {
			h = "0" + h
		}
		h = h[len(h)-width:]
		out := make([]string, 0, width)
		for k := len(h) - 1; k >= 0; k-- {
			out = append(out, string(h[k]))
		}
		return strings.Join(out, "."), nil
	}
	return "", fmt.Errorf("invalid base %q in ${%s}", base, spec)
}
