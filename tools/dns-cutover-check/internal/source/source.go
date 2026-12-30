// Package source turns zone content (a zone file, an AXFR or a list of
// names) into the (name, type) entries to compare.
package source

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/cutover"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnsname"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/zone"
)

// ZoneFile reads the entries of a zone file (RFC 1035 master file, with
// $INCLUDE, $GENERATE and RFC 3597 syntax). Syntax errors are fatal: a
// partially read zone would silently shrink the comparison.
func ZoneFile(path, origin string, fs zone.FS) ([]cutover.Entry, error) {
	o, _, err := dnsname.Parse(dnswire.Fqdn(origin), dnsname.Name{})
	if err != nil {
		return nil, fmt.Errorf("origin %q: %w", origin, err)
	}
	res := zone.ParseFile(path, zone.Options{Origin: o, FS: fs})
	if res.FatalErr != nil {
		return nil, res.FatalErr
	}
	if len(res.Errors) > 0 {
		msgs := make([]string, 0, 3)
		for i, e := range res.Errors {
			if i == 3 {
				msgs = append(msgs, fmt.Sprintf("and %d more", len(res.Errors)-3))
				break
			}
			msgs = append(msgs, e.Error())
		}
		return nil, fmt.Errorf("%d syntax error(s): %s (zonelint gives the details)", len(res.Errors), strings.Join(msgs, "; "))
	}
	out := make([]cutover.Entry, 0, len(res.Records))
	for _, rr := range res.Records {
		if rr.Class != "" && rr.Class != "IN" {
			continue
		}
		out = append(out, cutover.Entry{Name: rr.Owner.Key(), Type: dnswire.Type(rr.Type)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no records", path)
	}
	return out, nil
}

// FromRRs converts transferred records to entries.
func FromRRs(rrs []dnswire.RR) []cutover.Entry {
	out := make([]cutover.Entry, 0, len(rrs))
	for _, rr := range rrs {
		if rr.Class != dnswire.ClassINET {
			continue
		}
		out = append(out, cutover.Entry{Name: dnswire.CanonicalName(rr.Name), Type: rr.Type})
	}
	return out
}

// DefaultNameTypes are queried for a names-file line without types.
var DefaultNameTypes = []dnswire.Type{dnswire.TypeA, dnswire.TypeAAAA, dnswire.TypeMX, dnswire.TypeTXT}

// Names reads a list of names, one per line: "name [TYPE ...]". Names
// without a trailing dot are relative to the zone, "@" is the apex, '#'
// and ';' start comments. A line without types gets A, AAAA, MX and TXT.
func Names(r io.Reader, zoneName string) ([]cutover.Entry, error) {
	zoneName = dnswire.CanonicalName(zoneName)
	var out []cutover.Entry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		s := sc.Text()
		if i := strings.IndexAny(s, "#;"); i >= 0 {
			s = s[:i]
		}
		f := strings.Fields(s)
		if len(f) == 0 {
			continue
		}
		name := f[0]
		switch {
		case name == "@":
			name = zoneName
		case strings.HasSuffix(name, "."):
		default:
			name = name + "." + zoneName
		}
		if err := dnswire.ValidateName(name); err != nil {
			return nil, fmt.Errorf("line %d: %q: %w", line, f[0], err)
		}
		name = dnswire.CanonicalName(name)
		if !dnswire.IsSubdomain(name, zoneName) {
			return nil, fmt.Errorf("line %d: %s is not in zone %s", line, name, zoneName)
		}
		types := DefaultNameTypes
		if len(f) > 1 {
			types = nil
			for _, ts := range f[1:] {
				t, ok := zone.ParseType(ts)
				if !ok {
					return nil, fmt.Errorf("line %d: unknown type %q", line, ts)
				}
				types = append(types, dnswire.Type(t))
			}
		}
		for _, t := range types {
			out = append(out, cutover.Entry{Name: name, Type: t})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no names")
	}
	return out, nil
}
