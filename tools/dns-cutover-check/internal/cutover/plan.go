package cutover

import (
	"sort"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
)

// Entry is a (name, type) pair known to exist in the zone.
type Entry struct {
	Name string
	Type dnswire.Type
}

// Query is one question asked to every server of both sides.
type Query struct {
	Name string       `json:"name"`
	Type dnswire.Type `json:"-"`
	// Why is empty for records of the zone, "alias" for the A query added
	// for each CNAME owner (detects flattening), "wildcard probe" for a
	// random name that does not exist in the zone.
	Why string `json:"why,omitempty"`
}

// Plan is the set of queries derived from the zone content.
type Plan struct {
	Queries []Query
	// WildcardParents are the names W for which *.W exists, with the types
	// present at *.W.
	WildcardParents map[string][]dnswire.Type
	// Skipped counts entries not queried: outside the zone, below a
	// delegation (glue, occluded data), or DNSSEC/provider-specific types
	// that are compared separately.
	Skipped int
}

// Types never compared RRset by RRset: DNSSEC records differ by design
// between two signers (they are checked by the DNSSEC analysis), the apex
// SOA and NS are compared by dedicated checks, ZONEMD digests the zone as
// one provider serves it.
var skipTypes = map[dnswire.Type]bool{
	dnswire.TypeRRSIG: true, dnswire.TypeNSEC: true, dnswire.TypeNSEC3: true,
	51 /* NSEC3PARAM */ : true, dnswire.TypeDNSKEY: true, 59 /* CDS */ : true,
	60 /* CDNSKEY */ : true, 63 /* ZONEMD */ : true, dnswire.TypeSOA: true,
	dnswire.TypeOPT: true, dnswire.TypeAXFR: true, 251 /* IXFR */ : true, 255 /* ANY */ : true,
}

// BuildPlan derives the queries for zone from entries.
func BuildPlan(zone string, entries []Entry) Plan {
	zone = dnswire.CanonicalName(zone)
	p := Plan{WildcardParents: map[string][]dnswire.Type{}}
	cuts := map[string]bool{}
	for _, e := range entries {
		n := dnswire.CanonicalName(e.Name)
		if e.Type == dnswire.TypeNS && n != zone && dnswire.IsSubdomain(n, zone) {
			cuts[n] = true
		}
	}
	below := func(n string) (atCut, under bool) {
		for c := n; c != zone && dnswire.IsSubdomain(c, zone); c = dnswire.Parent(c) {
			if cuts[c] {
				if c == n {
					atCut = true
				} else {
					under = true
				}
			}
		}
		return
	}
	seen := map[Entry]bool{}
	add := func(q Query) {
		k := Entry{q.Name, q.Type}
		if !seen[k] {
			seen[k] = true
			p.Queries = append(p.Queries, q)
		}
	}
	wtypes := map[string]map[dnswire.Type]bool{}
	for _, e := range entries {
		n := dnswire.CanonicalName(e.Name)
		if !dnswire.IsSubdomain(n, zone) || skipTypes[e.Type] {
			p.Skipped++
			continue
		}
		if n == zone && e.Type == dnswire.TypeNS {
			continue // apex NS: dedicated check, not counted as skipped
		}
		atCut, under := below(n)
		if under || (atCut && e.Type != dnswire.TypeNS && e.Type != dnswire.TypeDS) {
			p.Skipped++
			continue
		}
		add(Query{Name: n, Type: e.Type})
		if e.Type == dnswire.TypeCNAME {
			add(Query{Name: n, Type: dnswire.TypeA, Why: "alias"})
		}
		if strings.HasPrefix(n, "*.") {
			w := dnswire.Parent(n)
			if wtypes[w] == nil {
				wtypes[w] = map[dnswire.Type]bool{}
			}
			t := e.Type
			if t == dnswire.TypeCNAME {
				t = dnswire.TypeA
			}
			wtypes[w][t] = true
		}
	}
	// Empty non-terminals (names that exist only because names below them
	// do): a server answering NXDOMAIN there hides the whole subtree from
	// resolvers that apply RFC 8020.
	owners := map[string]bool{zone: true}
	for _, e := range entries {
		owners[dnswire.CanonicalName(e.Name)] = true
	}
	for _, q := range append([]Query(nil), p.Queries...) {
		for a := dnswire.Parent(q.Name); a != zone && dnswire.IsSubdomain(a, zone); a = dnswire.Parent(a) {
			if owners[a] {
				continue
			}
			if _, under := below(a); under {
				continue
			}
			add(Query{Name: a, Type: dnswire.TypeA, Why: "empty non-terminal"})
		}
	}
	for w, ts := range wtypes {
		for t := range ts {
			p.WildcardParents[w] = append(p.WildcardParents[w], t)
		}
		sort.Slice(p.WildcardParents[w], func(i, j int) bool { return p.WildcardParents[w][i] < p.WildcardParents[w][j] })
	}
	sort.SliceStable(p.Queries, func(i, j int) bool {
		if p.Queries[i].Name != p.Queries[j].Name {
			return p.Queries[i].Name < p.Queries[j].Name
		}
		return p.Queries[i].Type < p.Queries[j].Type
	})
	return p
}

// DefaultEntries is the minimal set of names checked when no zone data is
// given: the apex and the names most services depend on.
func DefaultEntries(zone string) []Entry {
	zone = dnswire.CanonicalName(zone)
	var out []Entry
	for _, t := range []dnswire.Type{dnswire.TypeA, dnswire.TypeAAAA, dnswire.TypeMX, dnswire.TypeTXT, 257 /* CAA */} {
		out = append(out, Entry{zone, t})
	}
	out = append(out, Entry{"www." + zone, dnswire.TypeA}, Entry{"www." + zone, dnswire.TypeAAAA},
		Entry{"_dmarc." + zone, dnswire.TypeTXT})
	return out
}

// probes returns the random-name queries for the apex and each wildcard parent.
func (p Plan) probes(zone, label string) []Query {
	zone = dnswire.CanonicalName(zone)
	qs := []Query{
		{Name: label + "." + zone, Type: dnswire.TypeA, Why: "wildcard probe"},
		{Name: label + "." + zone, Type: dnswire.TypeTXT, Why: "wildcard probe"},
	}
	var ws []string
	for w := range p.WildcardParents {
		if w != zone {
			ws = append(ws, w)
		}
	}
	sort.Strings(ws)
	for _, w := range ws {
		for _, t := range p.WildcardParents[w] {
			qs = append(qs, Query{Name: label + "." + w, Type: t, Why: "wildcard probe"})
		}
	}
	if ts, ok := p.WildcardParents[zone]; ok {
		for _, t := range ts {
			if t != dnswire.TypeA && t != dnswire.TypeTXT {
				qs = append(qs, Query{Name: label + "." + zone, Type: t, Why: "wildcard probe"})
			}
		}
	}
	return qs
}
