package cutover

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
)

// compareQuery compares the answers of the old and new servers to q.
func compareQuery(q Query, olds, news []*Answer) []Finding {
	var out []Finding
	base := Finding{Name: q.Name, Type: q.Type.String()}
	var ref *Answer
	var bad []string
	for _, a := range olds {
		if !a.Kind.Usable() {
			bad = append(bad, a.Server+" ("+describe(a)+")")
			continue
		}
		if ref == nil {
			ref = a
			continue
		}
		if a.Key() != ref.Key() {
			f := base
			f.Check, f.Severity = "old-inconsistent", Warning
			f.Server = a.Server
			f.Message = fmt.Sprintf("old servers disagree: %s answers %s, %s answers %s (the first is the reference)",
				ref.Server, describe(ref), a.Server, describe(a))
			f.Old, f.New = ref.Data, a.Data
			out = append(out, f)
		}
	}
	if len(bad) > 0 {
		f := base
		f.Check, f.Severity = "old-unusable", Warning
		f.Message = "no usable answer from " + strings.Join(bad, ", ")
		out = append(out, f)
	}
	if ref == nil {
		return out // nothing to compare with; reported above
	}
	// Group new servers giving the same answer to keep the report short.
	type group struct {
		a       *Answer
		servers []string
	}
	var groups []*group
	for _, a := range news {
		k := fmt.Sprintf("%s|%d|%s", a.Key(), a.TTL, a.Error)
		found := false
		for _, g := range groups {
			if fmt.Sprintf("%s|%d|%s", g.a.Key(), g.a.TTL, g.a.Error) == k {
				g.servers = append(g.servers, a.Server)
				found = true
				break
			}
		}
		if !found {
			groups = append(groups, &group{a: a, servers: []string{a.Server}})
		}
	}
	for _, g := range groups {
		if f, ok := compareAnswers(q, ref, g.a); ok {
			f.Name, f.Type = base.Name, base.Type
			f.Server = strings.Join(g.servers, ",")
			out = append(out, f)
		}
	}
	return out
}

// compareAnswers returns the finding for one new answer against the
// reference old answer, if they differ in a way clients notice.
func compareAnswers(q Query, ref, n *Answer) (Finding, bool) {
	f := Finding{Old: ref.Data, New: n.Data}
	set := func(check, format string, a ...any) (Finding, bool) {
		f.Check, f.Severity, f.Message = check, SeverityOf(check), fmt.Sprintf(format, a...)
		return f, true
	}
	if !n.Kind.Usable() {
		f.Old, f.New = nil, nil
		return set("new-unusable", "no usable answer: %s", describe(n))
	}
	if ref.Key() == n.Key() {
		if ref.Kind.Positive() && ref.TTL != n.TTL {
			f.Old, f.New = []string{fmt.Sprint(ref.TTL)}, []string{fmt.Sprint(n.TTL)}
			return set("ttl-differs", "TTL %d on the old servers, %d on the new one", ref.TTL, n.TTL)
		}
		return f, false
	}
	if q.Why == "wildcard probe" {
		return set("wildcard-differs", "non-existent name: old servers answer %s, new server answers %s", describe(ref), describe(n))
	}
	rk, nk := ref.Kind, n.Kind
	switch {
	case rk == KindReferral || nk == KindReferral:
		if rk == KindReferral && !nk.Positive() {
			return set("missing", "delegation to a child zone is missing on the new server (%s): the child zone becomes unreachable", describe(n))
		}
		if nk == KindReferral && !rk.Positive() {
			return set("extra", "the new server delegates this name to a child zone that the old servers do not know")
		}
		return set("referral-differs", "the delegation differs: old servers answer %s, new server answers %s", describe(ref), describe(n))
	case q.Type == dnswire.TypeCNAME && rk == KindData && nk == KindNoData:
		return set("cname-flattened", "the CNAME is no longer served, yet the name still exists on the new server (flattened into other record types?)")
	case rk.Positive() && !nk.Positive():
		return set("missing", "%s on the old servers, %s on the new server", describe(ref), describe(n))
	case !rk.Positive() && nk.Positive():
		return set("extra", "%s on the old servers, %s on the new server", describe(ref), describe(n))
	case rk == KindNoData && nk == KindNXDomain:
		return set("nxdomain-cut", "the name exists (NODATA) on the old servers but the new server answers NXDOMAIN: resolvers applying RFC 8020 will deny every name below it")
	case rk == KindNXDomain && nk == KindNoData:
		return set("negative-differs", "NXDOMAIN on the old servers, NODATA on the new server")
	case rk == KindCNAME && nk == KindData:
		return set("cname-flattened", "the old servers answer with a CNAME, the new server with %s records (CNAME flattening/ALIAS): clients no longer follow the target's changes, and geo/latency steering of the target is lost", q.Type)
	case rk == KindData && nk == KindCNAME:
		return set("cname-introduced", "the old servers serve %s records, the new server answers with a CNAME", q.Type)
	}
	if q.Type == dnswire.TypeTXT && rk == KindData && nk == KindData && sameJoinedTXT(ref.RRs, n.RRs) {
		return set("txt-split-differs", "same text, split into different character-strings")
	}
	onlyOld, onlyNew := diffSets(ref.Data, n.Data)
	f.Old, f.New = onlyOld, onlyNew
	return set("rrset-differs", "%d record(s) only on the old servers, %d only on the new server", len(onlyOld), len(onlyNew))
}

func describe(a *Answer) string {
	switch a.Kind {
	case KindError:
		return "error: " + a.Error
	case KindRefused, KindServFail:
		return a.Rcode
	case KindLame:
		return "a non-authoritative " + a.Rcode + " (lame: zone not loaded?)"
	case KindNXDomain:
		return "NXDOMAIN"
	case KindNoData:
		return "NODATA"
	case KindCNAME:
		return "a CNAME to " + strings.TrimPrefix(strings.Join(a.Data, ", "), "CNAME ")
	case KindReferral:
		return fmt.Sprintf("a referral (%d NS)", len(a.Data))
	default:
		return fmt.Sprintf("%d record(s)", len(a.Data))
	}
}

func diffSets(a, b []string) (onlyA, onlyB []string) {
	in := func(s []string) map[string]bool {
		m := map[string]bool{}
		for _, x := range s {
			m[x] = true
		}
		return m
	}
	ma, mb := in(a), in(b)
	for _, x := range a {
		if !mb[x] {
			onlyA = append(onlyA, x)
		}
	}
	for _, x := range b {
		if !ma[x] {
			onlyB = append(onlyB, x)
		}
	}
	return
}

func sameJoinedTXT(a, b []dnswire.RR) bool {
	j := func(rrs []dnswire.RR) []string {
		var out []string
		for _, rr := range rrs {
			if t, ok := rr.Data.(*dnswire.TXT); ok {
				out = append(out, t.Joined())
			} else {
				return nil
			}
		}
		sort.Strings(out)
		return out
	}
	ja, jb := j(a), j(b)
	if ja == nil || jb == nil || len(ja) != len(jb) {
		return false
	}
	for i := range ja {
		if ja[i] != jb[i] {
			return false
		}
	}
	return true
}
