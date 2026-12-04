package spf

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/resolver"
)

// RFC 7208 section 4.6.4 limits.
const (
	MaxLookups     = 10
	MaxVoidLookups = 2
	MaxMXNames     = 10
	// walkBudget stops the walk once a tree is obviously broken, so a
	// pathological include chain cannot make the tool send hundreds of
	// queries.
	walkBudget = 40
)

const check = "spf"

// Node is one record of the include/redirect tree.
type Node struct {
	Domain   string  `json:"domain"`
	Via      string  `json:"via,omitempty"`
	Record   string  `json:"record,omitempty"`
	Lookups  int     `json:"lookups"`
	Error    string  `json:"error,omitempty"`
	Children []*Node `json:"children,omitempty"`
}

// Result is the outcome of the SPF audit of one domain.
type Result struct {
	Record      string `json:"record,omitempty"`
	Lookups     int    `json:"lookups"`
	VoidLookups int    `json:"void_lookups"`
	// All is the effective "all" term of the domain ("-all", "~all",
	// "?all", "+all"), following redirects; empty when there is none.
	All  string `json:"all,omitempty"`
	Tree *Node  `json:"tree,omitempty"`
	// Truncated is set when the walk stopped early.
	Truncated bool         `json:"truncated,omitempty"`
	Findings  finding.List `json:"-"`
}

type walker struct {
	r    resolver.Resolver
	res  *Result
	path []string
	// allUnknown is set when the effective "all" could not be determined
	// (redirect with macros or to a broken record).
	allUnknown bool
}

// Audit fetches and evaluates the SPF policy of domain.
func Audit(ctx context.Context, r resolver.Resolver, domain string) *Result {
	w := &walker{r: r, res: &Result{}}
	domain = dnswire.CanonicalName(domain)
	rec, txt, err := w.fetch(ctx, domain)
	res := w.res
	switch {
	case err != nil && errors.Is(err, errNone):
		res.Findings.Add(check, finding.Warning, short(domain), "no SPF record: receivers cannot check which hosts may send mail for this domain (publish at least \"v=spf1 -all\" if it sends no mail)")
		return res
	case err != nil && errors.Is(err, errTemp):
		res.Findings.Add(check, finding.Unknown, short(domain), "SPF lookup failed: %v", err)
		return res
	case err != nil:
		res.Record = txt
		res.Findings.Add(check, finding.Critical, short(domain), "permerror: %v", err)
		return res
	}
	res.Record = txt
	res.Tree = &Node{Domain: short(domain), Record: txt}
	w.path = []string{domain}
	all := w.walk(ctx, domain, rec, res.Tree, true)
	res.All = all
	w.summarise(domain, rec)
	return res
}

var (
	errNone = errors.New("no SPF record")
	errTemp = errors.New("temporary DNS error")
)

// fetch returns the single SPF record of domain.
func (w *walker) fetch(ctx context.Context, domain string) (*Record, string, error) {
	ans, err := w.r.Lookup(ctx, domain, dnswire.TypeTXT)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", errTemp, err)
	}
	var recs []string
	for _, s := range ans.TXT() {
		if IsSPF(s) {
			recs = append(recs, s)
		}
	}
	switch len(recs) {
	case 0:
		if ans.Empty() {
			w.res.VoidLookups++
		}
		return nil, "", errNone
	case 1:
	default:
		return nil, recs[0], fmt.Errorf("%d SPF records at %s (exactly one is allowed, RFC 7208 4.5)", len(recs), short(domain))
	}
	rec, err := Parse(recs[0])
	if err != nil {
		return nil, recs[0], fmt.Errorf("syntax error in the SPF record of %s: %v", short(domain), err)
	}
	return rec, recs[0], nil
}

// walk evaluates the lookups of rec and returns its effective "all" term.
func (w *walker) walk(ctx context.Context, domain string, rec *Record, node *Node, top bool) string {
	res := w.res
	allTerm := ""
	sawAll := false
	for _, t := range rec.Terms {
		if res.Truncated || ctx.Err() != nil {
			return allTerm
		}
		if t.Counts() && !t.Modifier {
			res.Lookups++
			node.Lookups++
		}
		if sawAll && !t.Modifier {
			if top {
				res.Findings.Add(check, finding.Warning, short(domain), "%q after \"all\" is never evaluated", t.Raw)
			}
			continue
		}
		switch t.Name {
		case "all":
			sawAll = true
			allTerm = string(t.Qualifier) + "all"
		case "include":
			if t.HasMacro {
				res.Findings.Add(check, finding.Info, short(domain), "include with macros (%s) cannot be followed without an SMTP transaction", t.Arg)
				continue
			}
			w.follow(ctx, domain, t, node, "include")
		case "redirect":
			// handled after the mechanisms
		case "a", "mx", "exists":
			w.lookupTerm(ctx, domain, t)
		case "ptr":
			res.Findings.Add(check, finding.Warning, short(domain), "\"ptr\" mechanism is deprecated (RFC 7208 5.5): slow, unreliable and ignored by some receivers")
		case "ip4", "ip6":
			if top {
				w.checkNetwork(domain, t)
			}
		}
	}
	if rec.Redirect != nil {
		if sawAll {
			if top {
				res.Findings.Add(check, finding.Warning, short(domain), "redirect=%s is ignored because the record contains \"all\" (RFC 7208 6.1)", rec.Redirect.Arg)
			}
		} else {
			res.Lookups++
			node.Lookups++
			if rec.Redirect.HasMacro {
				res.Findings.Add(check, finding.Info, short(domain), "redirect with macros (%s) cannot be followed without an SMTP transaction", rec.Redirect.Arg)
				w.allUnknown = true
				return ""
			}
			all := w.follow(ctx, domain, *rec.Redirect, node, "redirect")
			if child := node.Children[len(node.Children)-1]; child.Error != "" {
				w.allUnknown = true
			}
			return all
		}
	}
	return allTerm
}

// follow walks an include or a redirect and returns the target's "all".
func (w *walker) follow(ctx context.Context, from string, t Term, parent *Node, via string) string {
	res := w.res
	target := dnswire.CanonicalName(t.Arg)
	child := &Node{Domain: short(target), Via: via}
	parent.Children = append(parent.Children, child)
	for _, p := range w.path {
		if p == target {
			child.Error = "loop"
			res.Findings.Add(check, finding.Critical, short(from), "permerror: %s loop: %s -> %s", via, strings.Join(shortAll(w.path), " -> "), short(target))
			return ""
		}
	}
	if res.Lookups > walkBudget {
		res.Truncated = true
		return ""
	}
	rec, txt, err := w.fetch(ctx, target)
	child.Record = txt
	switch {
	case err != nil && errors.Is(err, errNone):
		child.Error = "no SPF record"
		res.Findings.Add(check, finding.Critical, short(from), "permerror: %s:%s has no SPF record (RFC 7208 5.2 / 6.1)", via, short(target))
		return ""
	case err != nil && errors.Is(err, errTemp):
		child.Error = err.Error()
		res.Findings.Add(check, finding.Unknown, short(from), "temperror while following %s:%s: %v", via, short(target), err)
		return ""
	case err != nil:
		child.Error = err.Error()
		res.Findings.Add(check, finding.Critical, short(from), "permerror in %s:%s: %v", via, short(target), err)
		return ""
	}
	w.path = append(w.path, target)
	all := w.walk(ctx, target, rec, child, false)
	w.path = w.path[:len(w.path)-1]
	return all
}

// lookupTerm performs the lookups of a, mx and exists terms to count void
// lookups and the MX name limit.
func (w *walker) lookupTerm(ctx context.Context, domain string, t Term) {
	res := w.res
	if t.HasMacro {
		if t.Name != "exists" {
			res.Findings.Add(check, finding.Info, short(domain), "%q uses macros and cannot be checked without an SMTP transaction", t.Raw)
		}
		return
	}
	target := domain
	if t.Arg != "" {
		target = dnswire.CanonicalName(t.Arg)
	}
	switch t.Name {
	case "mx":
		ans, err := w.r.Lookup(ctx, target, dnswire.TypeMX)
		if err != nil {
			res.Findings.Add(check, finding.Unknown, short(domain), "temperror while resolving %q: %v", t.Raw, err)
			return
		}
		if ans.Empty() {
			res.VoidLookups++
			res.Findings.Add(check, finding.Warning, short(domain), "%q: %s has no MX record (void lookup)", t.Raw, short(target))
			return
		}
		if len(ans.RRs) > MaxMXNames {
			res.Findings.Add(check, finding.Critical, short(domain), "permerror: %q: %s has %d MX records (more than %d, RFC 7208 4.6.4)", t.Raw, short(target), len(ans.RRs), MaxMXNames)
		}
	case "a", "exists":
		empty := true
		types := []dnswire.Type{dnswire.TypeA}
		if t.Name == "a" {
			types = append(types, dnswire.TypeAAAA)
		}
		for _, qt := range types {
			ans, err := w.r.Lookup(ctx, target, qt)
			if err != nil {
				res.Findings.Add(check, finding.Unknown, short(domain), "temperror while resolving %q: %v", t.Raw, err)
				return
			}
			if !ans.Empty() {
				empty = false
			}
		}
		if empty {
			res.VoidLookups++
			res.Findings.Add(check, finding.Warning, short(domain), "%q: %s has no address record (void lookup)", t.Raw, short(target))
		}
	}
}

func (w *walker) checkNetwork(domain string, t Term) {
	p, ok := t.Prefix()
	if !ok {
		return
	}
	res := w.res
	switch {
	case p.Bits() == 0:
		res.Findings.Add(check, finding.Critical, short(domain), "%q authorises every %s address on the Internet", t.Raw, strings.ToUpper(t.Name[:2])+t.Name[2:])
	case (t.Name == "ip4" && p.Bits() < 16) || (t.Name == "ip6" && p.Bits() < 32):
		res.Findings.Add(check, finding.Warning, short(domain), "%q is very broad (/%d): every host in that range may send as this domain", t.Raw, p.Bits())
	case p.Addr().IsPrivate() || p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast():
		res.Findings.Add(check, finding.Info, short(domain), "%q is a private or local network: useless in public SPF, and it reveals internal addressing", t.Raw)
	}
}

func (w *walker) summarise(domain string, rec *Record) {
	res := w.res
	d := short(domain)
	switch {
	case res.Truncated:
		res.Findings.Add(check, finding.Critical, d, "permerror: walk stopped after %d DNS-querying terms (limit %d)", res.Lookups, MaxLookups)
	case res.Lookups > MaxLookups:
		res.Findings.Add(check, finding.Critical, d, "permerror: %d DNS-querying terms (include, a, mx, ptr, exists, redirect) exceed the limit of %d (RFC 7208 4.6.4); flatten or remove includes", res.Lookups, MaxLookups)
	case res.Lookups >= MaxLookups-1:
		res.Findings.Add(check, finding.Warning, d, "%d of %d DNS-querying terms used: one more include from a provider breaks SPF", res.Lookups, MaxLookups)
	}
	if res.VoidLookups > MaxVoidLookups {
		res.Findings.Add(check, finding.Critical, d, "permerror: %d void lookups exceed the limit of %d (RFC 7208 4.6.4)", res.VoidLookups, MaxVoidLookups)
	}
	switch res.All {
	case "+all":
		res.Findings.Add(check, finding.Critical, d, "\"+all\": every host on the Internet may send mail as this domain")
	case "?all":
		res.Findings.Add(check, finding.Warning, d, "\"?all\" (neutral) gives no protection; use \"~all\" with DMARC or \"-all\"")
	case "":
		if !res.Truncated && !w.allUnknown {
			res.Findings.Add(check, finding.Warning, d, "no \"all\" term (directly or through redirect): unlisted senders get the default neutral result")
		}
	}
}

func short(name string) string { return strings.TrimSuffix(name, ".") }

func shortAll(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = short(n)
	}
	return out
}
