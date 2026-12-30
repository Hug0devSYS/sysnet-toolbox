// Package zone parses DNS master files (RFC 1035 5, RFC 2308 $TTL,
// RFC 3597 unknown types, BIND $GENERATE) into resource records with
// file and line information, recovering from errors so that every problem
// of a file is reported in one run.
//
// Copied from zonelint (each tool is a standalone module).
package zone

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnsname"
)

// FS reads the files of a zone ($INCLUDE targets included).
type FS interface {
	ReadFile(path string) ([]byte, error)
}

// OSFS reads from the local file system.
type OSFS struct{}

// ReadFile implements FS.
func (OSFS) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// Options control parsing.
type Options struct {
	Origin       dnsname.Name
	FS           FS   // default OSFS
	NoInclude    bool // refuse $INCLUDE
	MaxRecords   int  // 0: DefaultMaxRecords
	MaxGenerate  int  // per $GENERATE directive; 0: DefaultMaxGenerate
	IncludeDepth int  // 0: DefaultIncludeDepth
}

// Limits.
const (
	DefaultMaxRecords   = 5_000_000
	DefaultMaxGenerate  = 65_536
	DefaultIncludeDepth = 10
)

// Error is a syntax error at a position.
type Error struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Msg  string `json:"message"`
}

func (e Error) Error() string { return fmt.Sprintf("%s:%d: %s", e.File, e.Line, e.Msg) }

// Result is a parsed zone file.
type Result struct {
	Origin   dnsname.Name
	Records  []*RR
	Errors   []Error
	Files    []string        // the file and every included file
	Disabled map[string]bool // checks disabled with "zonelint:disable=" comments
	// HasDefaultTTL is set when a $TTL directive was seen.
	HasDefaultTTL bool
	// FatalErr is set when parsing stopped early (record limit, unreadable
	// top-level file).
	FatalErr error
}

var (
	ignoreRe  = regexp.MustCompile(`zonelint:ignore=([A-Za-z0-9,_-]+)`)
	disableRe = regexp.MustCompile(`zonelint:disable=([A-Za-z0-9,_-]+)`)
)

// ErrTooManyRecords is returned when MaxRecords is exceeded.
var ErrTooManyRecords = errors.New("record limit exceeded")

type parser struct {
	opts       Options
	res        *Result
	stack      map[string]bool
	defaultTTL *uint32
	lastTTL    *uint32
	stop       bool
}

// ParseFile parses a zone file and the files it includes.
func ParseFile(path string, opts Options) *Result {
	if opts.FS == nil {
		opts.FS = OSFS{}
	}
	if opts.MaxRecords <= 0 {
		opts.MaxRecords = DefaultMaxRecords
	}
	if opts.MaxGenerate <= 0 {
		opts.MaxGenerate = DefaultMaxGenerate
	}
	if opts.IncludeDepth <= 0 {
		opts.IncludeDepth = DefaultIncludeDepth
	}
	p := &parser{opts: opts, res: &Result{Origin: opts.Origin, Disabled: map[string]bool{}}, stack: map[string]bool{}}
	data, err := opts.FS.ReadFile(path)
	if err != nil {
		p.res.FatalErr = err
		return p.res
	}
	origin := opts.Origin
	var owner *dnsname.Name
	p.parse(path, string(data), &origin, &owner, 0)
	return p.res
}

// ParseString parses zone data held in memory (tests, previous revisions).
func ParseString(name, src string, opts Options) *Result {
	return ParseFile(name, Options{Origin: opts.Origin, FS: memFS{name: name, src: src, next: opts.FS}, NoInclude: opts.NoInclude,
		MaxRecords: opts.MaxRecords, MaxGenerate: opts.MaxGenerate, IncludeDepth: opts.IncludeDepth})
}

type memFS struct {
	name, src string
	next      FS
}

func (m memFS) ReadFile(path string) ([]byte, error) {
	if path == m.name {
		return []byte(m.src), nil
	}
	if m.next != nil {
		return m.next.ReadFile(path)
	}
	return nil, os.ErrNotExist
}

func (p *parser) errorf(file string, line int, format string, a ...any) {
	p.res.Errors = append(p.res.Errors, Error{File: file, Line: line, Msg: fmt.Sprintf(format, a...)})
}

func (p *parser) parse(file, src string, origin *dnsname.Name, owner **dnsname.Name, depth int) {
	abs, _ := filepath.Abs(file)
	p.stack[abs] = true
	defer delete(p.stack, abs)
	p.res.Files = append(p.res.Files, file)
	for _, m := range disableRe.FindAllStringSubmatch(src, -1) {
		for _, id := range strings.Split(m[1], ",") {
			if id != "" {
				p.res.Disabled[id] = true
			}
		}
	}
	lines, lerrs := lex(src)
	for _, e := range lerrs {
		p.errorf(file, e.line, "%s", e.msg)
	}
	for _, ll := range lines {
		if p.stop {
			return
		}
		first := ll.tokens[0]
		if !ll.leadingBlank && !first.quoted && strings.HasPrefix(first.text, "$") {
			p.directive(file, ll, origin, owner, depth)
			continue
		}
		p.record(file, ll, *origin, owner)
	}
}

func (p *parser) directive(file string, ll logicalLine, origin *dnsname.Name, owner **dnsname.Name, depth int) {
	t := ll.tokens
	switch strings.ToUpper(t[0].text) {
	case "$ORIGIN":
		if len(t) != 2 {
			p.errorf(file, ll.line, "$ORIGIN needs exactly one name")
			return
		}
		n, _, err := dnsname.Parse(t[1].text, *origin)
		if err != nil {
			p.errorf(file, ll.line, "$ORIGIN: invalid name %q: %v", t[1].text, err)
			return
		}
		*origin = n
	case "$TTL":
		if len(t) != 2 {
			p.errorf(file, ll.line, "$TTL needs exactly one value")
			return
		}
		v, err := ParseTTL(t[1].text)
		if err != nil {
			p.errorf(file, ll.line, "$TTL: invalid TTL %q", t[1].text)
			return
		}
		p.defaultTTL = &v
		p.res.HasDefaultTTL = true
	case "$INCLUDE":
		if len(t) < 2 || len(t) > 3 {
			p.errorf(file, ll.line, "$INCLUDE needs a file name and an optional origin")
			return
		}
		if p.opts.NoInclude {
			p.errorf(file, ll.line, "$INCLUDE refused (--no-include)")
			return
		}
		if depth+1 > p.opts.IncludeDepth {
			p.errorf(file, ll.line, "$INCLUDE nesting deeper than %d", p.opts.IncludeDepth)
			return
		}
		path := t[1].text
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(file), path)
		}
		abs, _ := filepath.Abs(path)
		if p.stack[abs] {
			p.errorf(file, ll.line, "$INCLUDE loop: %s is already being read", t[1].text)
			return
		}
		data, err := p.opts.FS.ReadFile(path)
		if err != nil {
			p.errorf(file, ll.line, "$INCLUDE %s: %v", t[1].text, err)
			return
		}
		// The origin and the current owner are restored after the
		// included file (RFC 1035 5.1).
		sub := *origin
		if len(t) == 3 {
			n, _, err := dnsname.Parse(t[2].text, *origin)
			if err != nil {
				p.errorf(file, ll.line, "$INCLUDE: invalid origin %q: %v", t[2].text, err)
				return
			}
			sub = n
		}
		var subOwner *dnsname.Name
		p.parse(path, string(data), &sub, &subOwner, depth+1)
	case "$GENERATE":
		p.generate(file, ll, *origin, owner)
	default:
		p.errorf(file, ll.line, "unknown directive %s", t[0].text)
	}
}

func (p *parser) ignores(ll logicalLine) map[string]bool {
	var m map[string]bool
	for _, c := range ll.comments {
		for _, g := range ignoreRe.FindAllStringSubmatch(c, -1) {
			for _, id := range strings.Split(g[1], ",") {
				if id == "" {
					continue
				}
				if m == nil {
					m = map[string]bool{}
				}
				m[id] = true
			}
		}
	}
	return m
}

// record parses "[owner] [ttl] [class] type rdata" (TTL and class in either
// order).
func (p *parser) record(file string, ll logicalLine, origin dnsname.Name, owner **dnsname.Name) {
	t := ll.tokens
	i := 0
	var own dnsname.Name
	rel := false
	if ll.leadingBlank {
		if *owner == nil {
			p.errorf(file, ll.line, "record without owner name and no previous owner")
			return
		}
		own = **owner
	} else {
		n, r, err := dnsname.Parse(t[0].text, origin)
		if err != nil {
			p.errorf(file, ll.line, "invalid owner name %q: %v", t[0].text, err)
			return
		}
		own, rel = n, r
		i = 1
		o := n
		*owner = &o
	}
	rr, ok := p.header(file, ll.line, t, &i, false)
	if !ok {
		return
	}
	rr.Owner, rr.OwnerRel = own, rel
	rr.Ignore = p.ignores(ll)
	p.finish(file, ll.line, rr, t[i:], origin)
}

// header parses the TTL, class and type fields starting at *i.
func (p *parser) header(file string, line int, t []token, i *int, generate bool) (*RR, bool) {
	rr := &RR{File: file, Line: line}
	var ttl *uint32
	class := ""
	for k := 0; k < 2 && *i < len(t); k++ {
		f := t[*i].text
		if ttl == nil && !t[*i].quoted && looksLikeTTL(f) {
			v, err := ParseTTL(f)
			if err != nil {
				p.errorf(file, line, "invalid TTL %q (maximum %d)", f, MaxTTL)
				return nil, false
			}
			ttl = &v
			*i++
			continue
		}
		if c, ok := isClass(f); ok && class == "" {
			class = c
			*i++
			continue
		}
		break
	}
	if *i >= len(t) {
		p.errorf(file, line, "missing record type")
		return nil, false
	}
	typ, ok := ParseType(t[*i].text)
	if !ok {
		p.errorf(file, line, "unknown record type %q", t[*i].text)
		return nil, false
	}
	*i++
	if class == "" {
		class = "IN"
	}
	rr.Class, rr.Type = class, typ
	if ttl != nil {
		rr.TTL, rr.TTLSource = *ttl, TTLExplicit
		v := *ttl
		p.lastTTL = &v
	} else {
		rr.TTLSource = TTLDefault // resolved in finish
		if generate && p.defaultTTL == nil && p.lastTTL == nil {
			p.errorf(file, line, "no TTL specified")
			return nil, false
		}
	}
	return rr, true
}

func (p *parser) finish(file string, line int, rr *RR, rdata []token, origin dnsname.Name) {
	if len(rdata) == 0 {
		p.errorf(file, line, "%s record without RDATA", TypeString(rr.Type))
		return
	}
	for _, f := range rdata {
		rr.Fields = append(rr.Fields, f.text)
	}
	if rdata[0].text == `\#` && !rdata[0].quoted {
		if err := checkGeneric(rr.Fields[1:]); err != nil {
			p.errorf(file, line, "%s: %v", TypeString(rr.Type), err)
			return
		}
		rr.Generic = true
	} else {
		d, err := parseRdata(rr.Type, rdata, origin)
		if err != nil {
			p.errorf(file, line, "%s: %v", TypeString(rr.Type), err)
			return
		}
		rr.Data = d
	}
	if rr.TTLSource != TTLExplicit {
		switch {
		case p.defaultTTL != nil:
			rr.TTL, rr.TTLSource = *p.defaultTTL, TTLDefault
		case rr.Type == TypeSOA && rr.Data != nil:
			// BIND: "no TTL specified; using SOA MINTTL instead".
			rr.TTL, rr.TTLSource = rr.Data.(SOAData).Minimum, TTLSOAMin
			v := rr.TTL
			p.lastTTL = &v
		case p.lastTTL != nil:
			rr.TTL, rr.TTLSource = *p.lastTTL, TTLPrevious
		default:
			p.errorf(file, line, "no TTL specified (add a $TTL directive)")
			return
		}
	}
	if len(p.res.Records) >= p.opts.MaxRecords {
		p.res.FatalErr = fmt.Errorf("%w (%d)", ErrTooManyRecords, p.opts.MaxRecords)
		p.stop = true
		return
	}
	p.res.Records = append(p.res.Records, rr)
}

// checkGeneric validates "\# length hex..." (RFC 3597 5).
func checkGeneric(f []string) error {
	if len(f) == 0 {
		return errors.New(`\# needs a length`)
	}
	n, err := strconv.Atoi(f[0])
	if err != nil || n < 0 || n > 65535 {
		return fmt.Errorf(`invalid \# length %q`, f[0])
	}
	hexs := strings.Join(f[1:], "")
	if len(hexs) != 2*n {
		return fmt.Errorf(`\# length %d does not match %d octets of data`, n, len(hexs)/2)
	}
	for _, c := range hexs {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return errors.New(`\# data is not hexadecimal`)
		}
	}
	return nil
}
