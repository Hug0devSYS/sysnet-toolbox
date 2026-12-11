// Package audit runs ct-watch's checks over the certificates found in
// Certificate Transparency for the watched domains.
package audit

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/caa"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/ct"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/deploy"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/policy"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/state"
)

// Config drives one audit.
type Config struct {
	Policy *policy.Policy
	// Sources are queried for every domain; Inputs are files read instead
	// of (or in addition to) the sources.
	Sources []ct.Source
	Inputs  []string
	// CAA is nil when CAA checks are disabled.
	CAA *caa.Checker
	// Inventory is nil without --tlsaudit.
	Inventory   *deploy.Inventory
	DeployGrace time.Duration
	// State is nil without --state.
	State       *state.State
	OnlyNew     bool
	NewSeverity finding.Severity
	// Since > 0 restricts the audit to certificates issued within it.
	Since time.Duration
	Now   time.Time
}

// SourceStatus is the outcome of one source query.
type SourceStatus struct {
	Source string `json:"source"`
	Domain string `json:"domain,omitempty"`
	Certs  int    `json:"certificates"`
	Error  string `json:"error,omitempty"`
}

// CertReport is the audit of one certificate.
type CertReport struct {
	*ct.Cert
	CAADomains []string          `json:"caa_domains,omitempty"`
	Watched    []string          `json:"watched_names"`
	Foreign    []string          `json:"foreign_names,omitempty"`
	New        bool              `json:"new"`
	FirstSeen  *time.Time        `json:"first_seen,omitempty"`
	CAA        []*caa.Result     `json:"caa,omitempty"`
	Deployment *deploy.Result    `json:"deployment,omitempty"`
	Findings   []finding.Finding `json:"findings"`
	Status     finding.Severity  `json:"status"`
}

// Summary counts.
type Summary struct {
	Certificates int `json:"certificates"`
	New          int `json:"new"`
	Critical     int `json:"critical"`
	Warning      int `json:"warning"`
	Unknown      int `json:"unknown"`
	Info         int `json:"info"`
}

// Report is the result of one run.
type Report struct {
	Tool         string            `json:"tool"`
	Version      string            `json:"version"`
	CheckedAt    time.Time         `json:"checked_at"`
	Domains      []string          `json:"domains"`
	Subdomains   bool              `json:"include_subdomains"`
	Baseline     bool              `json:"baseline,omitempty"`
	Sources      []SourceStatus    `json:"sources"`
	Findings     []finding.Finding `json:"findings"`
	Certificates []*CertReport     `json:"certificates"`
	Summary      Summary           `json:"summary"`
	Status       finding.Severity  `json:"status"`
	// Collected is every certificate fetched (for --save and the state
	// file), before the --since / --only-new filters.
	Collected []*ct.Cert `json:"-"`
}

// Run executes the audit.
func Run(ctx context.Context, cfg Config) *Report {
	p := cfg.Policy
	rep := &Report{Tool: "ct-watch", CheckedAt: cfg.Now.UTC(), Domains: p.Domains, Subdomains: p.Subdomains()}
	var global finding.List

	// 1. Collect.
	var lists [][]*ct.Cert
	for _, d := range p.Domains {
		ok := len(cfg.Sources) == 0
		var errs []string
		for _, s := range cfg.Sources {
			certs, err := s.Fetch(ctx, d, p.Subdomains())
			st := SourceStatus{Source: s.Name(), Domain: d, Certs: len(certs)}
			if err != nil {
				st.Error = err.Error()
				errs = append(errs, err.Error())
			} else {
				ok = true
				lists = append(lists, certs)
			}
			rep.Sources = append(rep.Sources, st)
			if ctx.Err() != nil {
				break
			}
		}
		switch {
		case !ok:
			global.Add("source", finding.Unknown, d, "no CT source answered: %s", strings.Join(errs, "; "))
		case len(errs) > 0:
			global.Add("source", finding.Info, d, "partial CT coverage, a source failed: %s", strings.Join(errs, "; "))
		}
	}
	for _, in := range cfg.Inputs {
		certs, err := ct.LoadFile(in)
		st := SourceStatus{Source: "file:" + in, Certs: len(certs)}
		if err != nil {
			st.Error = err.Error()
			global.Add("source", finding.Unknown, in, "cannot read input: %v", err)
		} else {
			lists = append(lists, certs)
		}
		rep.Sources = append(rep.Sources, st)
	}
	if err := ctx.Err(); err != nil {
		global.Add("interrupted", finding.Unknown, "", "run interrupted (%v): results are incomplete", err)
	}
	all := ct.Merge(lists...)

	// 2. Scope: unexpired, at least one watched name not ignored.
	var scoped []*CertReport
	for _, c := range all {
		if !c.NotAfter.After(cfg.Now) {
			continue
		}
		cr := &CertReport{Cert: c}
		for _, n := range c.DNSNames {
			if watchedDomain(p, n) == "" {
				cr.Foreign = append(cr.Foreign, n)
				continue
			}
			if !policy.MatchAny(p.IgnoreNames, n) {
				cr.Watched = append(cr.Watched, n)
			}
		}
		if len(cr.Watched) == 0 {
			continue
		}
		rep.Collected = append(rep.Collected, c)
		scoped = append(scoped, cr)
	}

	// 3. New certificates.
	if cfg.State != nil {
		rep.Baseline = cfg.State.FirstRun()
		for _, cr := range scoped {
			if fs := cfg.State.FirstSeen(cr.Cert); !fs.IsZero() {
				fs := fs
				cr.FirstSeen = &fs
			}
			if cfg.State.IsNew(cr.Cert) && anyKnownDomain(cfg.State, p, cr.Watched) {
				cr.New = true
			}
		}
	}

	// 4. Per-certificate checks.
	caaErrs := map[string]bool{}
	unknownCA := map[string]bool{}
	for _, cr := range scoped {
		if cfg.Since > 0 && cr.NotBefore.Before(cfg.Now.Add(-cfg.Since)) {
			continue
		}
		if cfg.OnlyNew && !cr.New {
			continue
		}
		var fl finding.List
		cr.CAADomains = caa.Identify(cr.IssuerCAADomains, cr.IssuerOrg, cr.IssuerCN, cr.Issuer, p.CAAIdentities)
		subj := cr.Key
		if cr.New {
			fl.Add("new-certificate", cfg.NewSeverity, subj, "new certificate from %s for %s", cr.IssuerLabel(), short(cr.Watched, 5))
		}
		if len(p.AllowedIssuers) > 0 {
			if ok, _ := p.IssuerAllowed(cr.Cert, cr.CAADomains); !ok {
				fl.Add("unexpected-issuer", finding.Critical, subj, "issuer %q is not in the allowed issuers (%s)", cr.IssuerLabel(), strings.Join(p.AllowedIssuers, ", "))
			}
		}
		if len(p.ExpectedNames) > 0 {
			var unexpected []string
			for _, n := range cr.Watched {
				if !policy.MatchAny(p.ExpectedNames, n) {
					unexpected = append(unexpected, n)
				}
			}
			if len(unexpected) > 0 {
				fl.Add("unexpected-name", finding.Warning, subj, "names not in the expected inventory: %s", short(unexpected, 10))
			}
		}
		if len(cr.Foreign) > 0 {
			fl.Add("foreign-names", finding.Info, subj, "certificate also covers %d name(s) outside the watched domains: %s", len(cr.Foreign), short(cr.Foreign, 5))
		}
		if cfg.CAA != nil {
			for _, n := range cr.Watched {
				res, err := cfg.CAA.Evaluate(ctx, n, cr.CAADomains)
				if err != nil {
					key := strings.TrimPrefix(n, "*.")
					if !caaErrs[key] {
						caaErrs[key] = true
						global.Add("caa", finding.Unknown, key, "%v", err)
					}
					continue
				}
				switch res.Status {
				case caa.NotAuthorised:
					cr.CAA = append(cr.CAA, res)
					fl.Add("caa", finding.Warning, subj, "%s: issuer %s is not authorised by the current CAA records (%s); CAA is checked at issuance time, so either CAA changed since %s or the issuance did not honour it",
						n, cr.IssuerLabel(), res.Reason, cr.NotBefore.Format("2006-01-02"))
				case caa.UnknownCA:
					cr.CAA = append(cr.CAA, res)
					if !unknownCA[cr.IssuerLabel()] {
						unknownCA[cr.IssuerLabel()] = true
						global.Add("caa-unknown-ca", finding.Info, cr.IssuerLabel(), "CAA identity of issuer %q is unknown; add it to caa_identities in the policy to check CAA authorisation", cr.IssuerLabel())
					}
				}
			}
		}
		if lim, since := maxValidity(cr.NotBefore); lim > 0 && cr.Validity() > lim {
			fl.Add("validity", finding.Warning, subj, "validity of %d days exceeds the CA/Browser Forum maximum of %d days for certificates issued since %s",
				int(cr.Validity().Hours()/24), int(lim.Hours()/24), since)
		}
		if cr.Revoked {
			fl.Add("revoked", finding.Info, subj, "certificate is revoked")
		}
		if cfg.Inventory != nil {
			r := cfg.Inventory.Match(cr.Cert, cfg.Now, cfg.DeployGrace)
			cr.Deployment = &r
			switch r.Status {
			case deploy.NotDeployed:
				if !cr.Revoked {
					fl.Add("not-deployed", finding.Warning, subj, "valid certificate for audited name(s) %s is not served by any endpoint audited by tlsaudit (issued %s): an unknown deployment, a forgotten renewal, or a certificate obtained by someone else",
						short(cr.Watched, 5), cr.NotBefore.Format("2006-01-02"))
				}
			case deploy.Recent:
				fl.Add("not-deployed", finding.Info, subj, "issued %s ago and not deployed yet (within --deploy-grace)", roundDur(cfg.Now.Sub(cr.NotBefore)))
			}
		}
		cr.Findings = fl
		if cr.Findings == nil {
			cr.Findings = []finding.Finding{}
		}
		cr.Status = finding.Status(cr.Findings)
		rep.Certificates = append(rep.Certificates, cr)
	}

	// 5. Domain-level CAA hygiene: no CAA at all means every CA may issue.
	if cfg.CAA != nil {
		for _, d := range p.Domains {
			if caaErrs[d] {
				continue
			}
			owner, _, err := cfg.CAA.RelevantSet(ctx, d)
			if err != nil {
				if !caaErrs[d] {
					caaErrs[d] = true
					global.Add("caa", finding.Unknown, d, "CAA lookup: %v", err)
				}
				continue
			}
			if owner == "" {
				global.Add("no-caa", finding.Info, d, "no CAA records: every publicly trusted CA may issue for %s%s", d, suggestCAA(d, scoped))
			}
		}
	}

	rep.Findings = global
	if rep.Findings == nil {
		rep.Findings = []finding.Finding{}
	}
	all2 := append([]finding.Finding(nil), rep.Findings...)
	for _, cr := range rep.Certificates {
		all2 = append(all2, cr.Findings...)
		if cr.New {
			rep.Summary.New++
		}
	}
	for _, f := range all2 {
		switch f.Severity {
		case finding.Critical:
			rep.Summary.Critical++
		case finding.Warning:
			rep.Summary.Warning++
		case finding.Unknown:
			rep.Summary.Unknown++
		case finding.Info:
			rep.Summary.Info++
		}
	}
	rep.Summary.Certificates = len(rep.Certificates)
	rep.Status = finding.Status(all2)
	if rep.Certificates == nil {
		rep.Certificates = []*CertReport{}
	}
	return rep
}

// watchedDomain returns the watched domain that covers name, or "".
func watchedDomain(p *policy.Policy, name string) string {
	for _, d := range p.Domains {
		if ct.InScope(name, d, p.Subdomains()) {
			return d
		}
	}
	return ""
}

func anyKnownDomain(st *state.State, p *policy.Policy, names []string) bool {
	for _, n := range names {
		if d := watchedDomain(p, n); d != "" && st.Known(d) {
			return true
		}
	}
	return false
}

// validityLimits are the CA/Browser Forum Baseline Requirements maximum
// validity periods (ballots SC-31 and SC-081), by issuance date.
var validityLimits = []struct {
	from time.Time
	days int
}{
	{time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC), 47},
	{time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC), 100},
	{time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), 200},
	{time.Date(2020, 9, 1, 0, 0, 0, 0, time.UTC), 398},
}

func maxValidity(notBefore time.Time) (time.Duration, string) {
	for _, l := range validityLimits {
		if !notBefore.Before(l.from) {
			return time.Duration(l.days) * 24 * time.Hour, l.from.Format("2006-01-02")
		}
	}
	return 0, ""
}

// suggestCAA proposes CAA records from the CAs that issued the observed
// certificates.
func suggestCAA(domain string, certs []*CertReport) string {
	seen := map[string]bool{}
	var ids []string
	for _, cr := range certs {
		if watchedDomain(&policy.Policy{Domains: []string{domain}}, firstOr(cr.Watched)) == "" {
			continue
		}
		doms := caa.Identify(cr.IssuerCAADomains, cr.IssuerOrg, cr.IssuerCN, cr.Issuer, nil)
		if len(doms) == 0 || seen[cr.IssuerLabel()] {
			continue
		}
		seen[cr.IssuerLabel()] = true
		// One identifier per CA is enough: prefer the operator's
		// primary one (the first of the table for this issuer).
		id := primaryID(cr, doms)
		if !contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return ""
	}
	sort.Strings(ids)
	var b strings.Builder
	b.WriteString("; observed issuers suggest:")
	for _, id := range ids {
		fmt.Fprintf(&b, " %s. CAA 0 issue \"%s\";", domain, id)
	}
	return strings.TrimSuffix(b.String(), ";")
}

func primaryID(cr *CertReport, doms []string) string {
	for _, r := range caa.Builtin {
		m := strings.ToLower(r.Match)
		if strings.Contains(strings.ToLower(cr.IssuerOrg), m) || strings.Contains(strings.ToLower(cr.IssuerCN), m) {
			return r.Domains[0]
		}
	}
	return doms[0]
}

func firstOr(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func short(l []string, n int) string {
	if len(l) <= n {
		return strings.Join(l, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(l[:n], ", "), len(l)-n)
}

func roundDur(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
	return d.Round(time.Minute).String()
}
