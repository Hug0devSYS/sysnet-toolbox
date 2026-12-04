// Package dmarc parses DMARC records (RFC 7489, with the tags added by
// DMARCbis: np, psd, t), discovers the policy that applies to a domain with
// the DMARCbis DNS tree walk, and checks that external report destinations
// accepted to receive reports (RFC 7489 section 7.1).
package dmarc

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/resolver"
)

const check = "dmarc"

// Record is a parsed DMARC record.
type Record struct {
	Policy          string   `json:"p"`
	SubdomainPolicy string   `json:"sp,omitempty"`
	NonexistPolicy  string   `json:"np,omitempty"`
	Pct             int      `json:"pct"`
	ADKIM           string   `json:"adkim"`
	ASPF            string   `json:"aspf"`
	RUA             []string `json:"rua,omitempty"`
	RUF             []string `json:"ruf,omitempty"`
	Testing         bool     `json:"testing,omitempty"`
	// Unknown lists tags this parser does not know (ignored, RFC 7489 6.3).
	Unknown []string `json:"unknown_tags,omitempty"`
}

// IsDMARC reports whether a TXT string is a DMARC record candidate: its
// first tag is "v=DMARC1".
func IsDMARC(s string) bool {
	first, _, _ := strings.Cut(s, ";")
	name, val, ok := strings.Cut(first, "=")
	return ok && strings.TrimSpace(name) == "v" && strings.TrimSpace(val) == "DMARC1"
}

var policies = map[string]bool{"none": true, "quarantine": true, "reject": true}

// Parse parses a DMARC record.
func Parse(s string) (*Record, error) {
	if !IsDMARC(s) {
		return nil, errors.New("record does not start with \"v=DMARC1\"")
	}
	r := &Record{Pct: 100, ADKIM: "r", ASPF: "r"}
	seen := map[string]bool{}
	for i, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue // trailing ';' is common and allowed
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("tag %q has no value", part)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if seen[k] {
			return nil, fmt.Errorf("duplicate tag %q", k)
		}
		seen[k] = true
		if i == 0 {
			continue // v=DMARC1, checked above
		}
		switch k {
		case "v":
			return nil, errors.New("\"v\" must be the first tag")
		case "p", "sp", "np":
			lv := strings.ToLower(v)
			if !policies[lv] {
				return nil, fmt.Errorf("invalid %s=%q (none, quarantine or reject)", k, v)
			}
			switch k {
			case "p":
				r.Policy = lv
			case "sp":
				r.SubdomainPolicy = lv
			default:
				r.NonexistPolicy = lv
			}
		case "pct":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 100 {
				return nil, fmt.Errorf("invalid pct=%q (0-100)", v)
			}
			r.Pct = n
		case "adkim", "aspf":
			lv := strings.ToLower(v)
			if lv != "r" && lv != "s" {
				return nil, fmt.Errorf("invalid %s=%q (r or s)", k, v)
			}
			if k == "adkim" {
				r.ADKIM = lv
			} else {
				r.ASPF = lv
			}
		case "rua", "ruf":
			uris, err := parseURIs(v)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", k, err)
			}
			if k == "rua" {
				r.RUA = uris
			} else {
				r.RUF = uris
			}
		case "ri":
			if n, err := strconv.ParseUint(v, 10, 32); err != nil || n == 0 {
				return nil, fmt.Errorf("invalid ri=%q", v)
			}
		case "fo":
			for _, o := range strings.Split(v, ":") {
				switch strings.TrimSpace(o) {
				case "0", "1", "d", "s":
				default:
					return nil, fmt.Errorf("invalid fo=%q", v)
				}
			}
		case "rf":
			if !strings.EqualFold(v, "afrf") {
				return nil, fmt.Errorf("invalid rf=%q", v)
			}
		case "t":
			switch strings.ToLower(v) {
			case "y":
				r.Testing = true
			case "n":
			default:
				return nil, fmt.Errorf("invalid t=%q (y or n)", v)
			}
		case "psd":
			switch strings.ToLower(v) {
			case "y", "n", "u":
			default:
				return nil, fmt.Errorf("invalid psd=%q", v)
			}
		default:
			r.Unknown = append(r.Unknown, k)
		}
	}
	return r, nil
}

// parseURIs parses a comma-separated DMARC URI list; each URI may end with
// "!size".
func parseURIs(v string) ([]string, error) {
	var out []string
	for _, raw := range strings.Split(v, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil, errors.New("empty URI")
		}
		uri := raw
		if i := strings.LastIndexByte(raw, '!'); i > 0 {
			uri = raw[:i]
			size := strings.TrimRight(strings.ToLower(raw[i+1:]), "kmgt")
			if _, err := strconv.ParseUint(size, 10, 64); err != nil {
				return nil, fmt.Errorf("invalid size limit in %q", raw)
			}
		}
		u, err := url.Parse(uri)
		if err != nil || u.Scheme == "" {
			return nil, fmt.Errorf("invalid URI %q", raw)
		}
		if strings.EqualFold(u.Scheme, "mailto") {
			if _, err := mailtoDomain(uri); err != nil {
				return nil, err
			}
		}
		out = append(out, uri)
	}
	return out, nil
}

func mailtoDomain(uri string) (string, error) {
	addr := uri[len("mailto:"):]
	if i := strings.IndexByte(addr, '?'); i >= 0 {
		addr = addr[:i]
	}
	if u, err := url.PathUnescape(addr); err == nil {
		addr = u
	}
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return "", fmt.Errorf("invalid mailto address %q", uri)
	}
	return strings.ToLower(strings.TrimSuffix(addr[at+1:], ".")), nil
}

// Result is the outcome of the DMARC audit of one domain.
type Result struct {
	Record string `json:"record,omitempty"`
	// FoundAt is the domain whose _dmarc record applies.
	FoundAt string  `json:"found_at,omitempty"`
	Parsed  *Record `json:"parsed,omitempty"`
	// Effective is the policy that applies to the audited domain itself.
	Effective string       `json:"effective_policy,omitempty"`
	Findings  finding.List `json:"-"`
}

// maxWalkLabels is the DMARCbis tree-walk starting depth.
const maxWalkLabels = 8

// Audit discovers and checks the DMARC policy of domain. orgDomain, when
// non-empty, is queried after the domain itself instead of the tree walk.
func Audit(ctx context.Context, r resolver.Resolver, domain, orgDomain string) *Result {
	res := &Result{}
	d := dnswire.CanonicalName(domain)
	sd := strings.TrimSuffix(d, ".")
	for _, cand := range candidates(d, orgDomain) {
		ans, err := r.Lookup(ctx, "_dmarc."+cand, dnswire.TypeTXT)
		if err != nil {
			res.Findings.Add(check, finding.Unknown, sd, "DMARC lookup at _dmarc.%s failed: %v", strings.TrimSuffix(cand, "."), err)
			return res
		}
		var recs []string
		for _, s := range ans.TXT() {
			if IsDMARC(s) {
				recs = append(recs, s)
			}
		}
		if len(recs) == 0 {
			continue
		}
		res.FoundAt = strings.TrimSuffix(cand, ".")
		res.Record = recs[0]
		if len(recs) > 1 {
			res.Findings.Add(check, finding.Critical, sd, "%d DMARC records at _dmarc.%s: receivers ignore them all (RFC 7489 6.6.3)", len(recs), res.FoundAt)
			return res
		}
		rec, err := Parse(recs[0])
		if err != nil {
			res.Findings.Add(check, finding.Critical, sd, "invalid DMARC record at _dmarc.%s: %v", res.FoundAt, err)
			return res
		}
		res.Parsed = rec
		evaluate(ctx, r, res, d, cand == d)
		return res
	}
	res.Findings.Add(check, finding.Warning, sd, "no DMARC policy (neither _dmarc.%s nor a parent domain): spoofing of this domain is not reported or blocked; start with p=none and a rua address", sd)
	return res
}

// candidates returns the names whose _dmarc record is queried, in order:
// the domain, then (DMARCbis tree walk) its parents from at most 7 labels
// down to two labels; or only the explicit organisational domain.
func candidates(d, org string) []string {
	out := []string{d}
	if org != "" {
		o := dnswire.CanonicalName(org)
		if o != d {
			out = append(out, o)
		}
		return out
	}
	labels := strings.Split(strings.TrimSuffix(d, "."), ".")
	start := len(labels) - 1
	if start > maxWalkLabels-1 {
		start = maxWalkLabels - 1
	}
	for n := start; n >= 2; n-- {
		out = append(out, strings.Join(labels[len(labels)-n:], ".")+".")
	}
	return out
}

func evaluate(ctx context.Context, r resolver.Resolver, res *Result, d string, own bool) {
	rec := res.Parsed
	sd := strings.TrimSuffix(d, ".")
	if rec.Policy == "" {
		if len(rec.RUA) > 0 {
			res.Findings.Add(check, finding.Warning, sd, "the p tag is missing: receivers treat the record as p=none (RFC 7489 6.6.3)")
			rec.Policy = "none"
		} else {
			res.Findings.Add(check, finding.Critical, sd, "the p tag is missing and there is no rua: the record is ignored")
			return
		}
	}
	res.Effective = rec.Policy
	if !own {
		if rec.SubdomainPolicy != "" {
			res.Effective = rec.SubdomainPolicy
		}
		res.Findings.Add(check, finding.Info, sd, "no _dmarc record of its own: the policy of %s applies (effective p=%s)", res.FoundAt, res.Effective)
	}
	switch res.Effective {
	case "none":
		res.Findings.Add(check, finding.Warning, sd, "policy is p=none: spoofed mail is only reported, never quarantined or rejected")
	case "quarantine":
		res.Findings.Add(check, finding.Info, sd, "policy is p=quarantine; move to p=reject once reports show no legitimate failures")
	}
	if rec.Pct < 100 && res.Effective != "none" {
		res.Findings.Add(check, finding.Warning, sd, "pct=%d: the policy is applied to only %d%% of failing mail", rec.Pct, rec.Pct)
	}
	if rec.Testing {
		res.Findings.Add(check, finding.Warning, sd, "t=y (testing): DMARCbis receivers apply one level below the published policy")
	}
	if own && rec.SubdomainPolicy != "" && weaker(rec.SubdomainPolicy, rec.Policy) {
		res.Findings.Add(check, finding.Warning, sd, "sp=%s is weaker than p=%s: subdomains can be spoofed more easily than the domain itself", rec.SubdomainPolicy, rec.Policy)
	}
	if len(rec.RUA) == 0 {
		res.Findings.Add(check, finding.Warning, sd, "no rua: aggregate reports are not collected, so failures and spoofing go unnoticed")
	}
	if len(rec.Unknown) > 0 {
		res.Findings.Add(check, finding.Info, sd, "unknown tags ignored: %s", strings.Join(rec.Unknown, ", "))
	}
	done := map[string]bool{}
	checkDestinations(ctx, r, res, "rua", rec.RUA, done)
	checkDestinations(ctx, r, res, "ruf", rec.RUF, done)
}

var strength = map[string]int{"none": 0, "quarantine": 1, "reject": 2}

func weaker(a, b string) bool { return strength[a] < strength[b] }

// checkDestinations verifies that external report receivers published the
// authorisation record <policy-domain>._report._dmarc.<receiver> (RFC 7489
// section 7.1). Receivers at, above or below the policy domain need no
// authorisation. Without the Public Suffix List, a sibling domain of the
// same organisation (a.example.com reporting to b.example.com) is treated as
// external, which may produce a harmless extra warning.
func checkDestinations(ctx context.Context, r resolver.Resolver, res *Result, tag string, uris []string, done map[string]bool) {
	policy := dnswire.CanonicalName(res.FoundAt)
	for _, u := range uris {
		if !strings.HasPrefix(strings.ToLower(u), "mailto:") {
			res.Findings.Add(check, finding.Info, res.FoundAt, "%s destination %s is not a mailto: URI; most receivers only send to mailto:", tag, u)
			continue
		}
		dom, err := mailtoDomain(u)
		if err != nil {
			continue
		}
		dd := dnswire.CanonicalName(dom)
		if done[dd] || dnswire.IsSubdomain(dd, policy) || dnswire.IsSubdomain(policy, dd) {
			continue
		}
		done[dd] = true
		name := res.FoundAt + "._report._dmarc." + dom
		ans, err := r.Lookup(ctx, name, dnswire.TypeTXT)
		if err != nil {
			res.Findings.Add(check, finding.Unknown, res.FoundAt, "cannot verify %s authorisation at %s: %v", tag, name, err)
			continue
		}
		ok := false
		for _, s := range ans.TXT() {
			if IsDMARC(s) {
				ok = true
			}
		}
		if !ok {
			res.Findings.Add(check, finding.Warning, res.FoundAt, "%s destination %s is in another domain and %s has no \"v=DMARC1\" TXT record: receivers will not send these reports (RFC 7489 7.1)", tag, u, name)
		}
	}
}
