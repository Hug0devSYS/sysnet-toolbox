// Package audit runs every mail-related check of mail-dns-audit for one
// domain and assembles the report.
package audit

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dane"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dkim"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dmarc"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/mtasts"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/resolver"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/spf"
)

// Check names, usable with Config.Skip.
var Checks = []string{"mx", "spf", "dmarc", "dkim", "mta-sts", "tls-rpt", "dane"}

// Config controls an audit.
type Config struct {
	Resolver resolver.Resolver
	Fetcher  mtasts.Fetcher
	// Prober, when non-nil, enables SMTP STARTTLS probes of every MX host.
	Prober *dane.Prober
	// Selectors are DKIM selectors to check; ProbeSelectors also tries
	// common selector names.
	Selectors      []string
	ProbeSelectors bool
	// OrgDomain replaces the DMARC tree walk.
	OrgDomain string
	// Skip disables checks by name (see Checks).
	Skip map[string]bool
	// CertWarn is the certificate expiry warning threshold.
	CertWarn time.Duration
	Now      func() time.Time
}

// MXHost describes one mail exchanger.
type MXHost struct {
	Preference uint16   `json:"preference"`
	Host       string   `json:"host"`
	CNAME      string   `json:"cname,omitempty"`
	Addresses  []string `json:"addresses"`
	// TLSA lists the TLSA records at _25._tcp.<host>.
	TLSA       []string `json:"tlsa,omitempty"`
	TLSASecure bool     `json:"tlsa_dnssec,omitempty"`
	// DANE is "", "active", "insecure", "unusable", "valid" (active and
	// matching the probed certificate) or "mismatch".
	DANE  string           `json:"dane,omitempty"`
	SMTP  *dane.SMTPResult `json:"smtp,omitempty"`
	tlsa  []*dnswire.TLSA  `json:"-"`
	addrs []netip.Addr     `json:"-"`
}

// Report is the audit of one domain.
type Report struct {
	Domain     string            `json:"domain"`
	Status     finding.Severity  `json:"status"`
	DNSSEC     bool              `json:"dnssec"`
	NullMX     bool              `json:"null_mx,omitempty"`
	ImplicitMX bool              `json:"implicit_mx,omitempty"`
	MX         []*MXHost         `json:"mx"`
	SPF        *spf.Result       `json:"spf,omitempty"`
	DMARC      *dmarc.Result     `json:"dmarc,omitempty"`
	DKIM       *dkim.Result      `json:"dkim,omitempty"`
	MTASTS     *mtasts.Result    `json:"mta_sts,omitempty"`
	Findings   []finding.Finding `json:"findings"`
	Duration   float64           `json:"duration_seconds"`
	Queries    int64             `json:"dns_queries,omitempty"`
}

type auditor struct {
	cfg Config
	rep *Report
	fl  finding.List
	d   string // canonical domain
}

// Run audits domain.
func Run(ctx context.Context, cfg Config, domain string) *Report {
	start := time.Now()
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.CertWarn == 0 {
		cfg.CertWarn = 14 * 24 * time.Hour
	}
	d := dnswire.CanonicalName(domain)
	a := &auditor{cfg: cfg, d: d, rep: &Report{Domain: strings.TrimSuffix(d, "."), MX: []*MXHost{}}}
	a.run(ctx)
	if q, ok := cfg.Resolver.(interface{ Queries() int64 }); ok {
		a.rep.Queries = q.Queries()
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		a.fl.Add("audit", finding.Unknown, a.rep.Domain, "time budget exhausted (--max-time): the audit is incomplete")
	case ctx.Err() != nil:
		a.fl.Add("audit", finding.Unknown, a.rep.Domain, "audit interrupted: the report is incomplete")
	}
	a.rep.Findings = sortFindings(a.fl)
	a.rep.Status = finding.Status(a.rep.Findings)
	a.rep.Duration = time.Since(start).Seconds()
	return a.rep
}

func (a *auditor) skip(c string) bool { return a.cfg.Skip[c] }

func (a *auditor) run(ctx context.Context) {
	exists := a.mx(ctx)
	if !exists {
		return
	}
	if !a.skip("spf") && ctx.Err() == nil {
		a.rep.SPF = spf.Audit(ctx, a.cfg.Resolver, a.d)
		a.fl = append(a.fl, a.rep.SPF.Findings...)
	}
	if !a.skip("dmarc") && ctx.Err() == nil {
		a.rep.DMARC = dmarc.Audit(ctx, a.cfg.Resolver, a.d, a.cfg.OrgDomain)
		a.fl = append(a.fl, a.rep.DMARC.Findings...)
	}
	if a.rep.NullMX {
		a.nullMXAdvice()
	}
	if !a.skip("dkim") && ctx.Err() == nil && (len(a.cfg.Selectors) > 0 || (a.cfg.ProbeSelectors && !a.rep.NullMX)) {
		a.rep.DKIM = dkim.Audit(ctx, a.cfg.Resolver, a.d, a.cfg.Selectors, a.cfg.ProbeSelectors && !a.rep.NullMX)
		a.fl = append(a.fl, a.rep.DKIM.Findings...)
	}
	if a.rep.NullMX {
		return // no inbound mail: transport security checks do not apply
	}
	var hosts []string
	for _, h := range a.rep.MX {
		hosts = append(hosts, h.Host)
	}
	if !a.skip("mta-sts") && ctx.Err() == nil {
		a.rep.MTASTS = mtasts.Audit(ctx, a.cfg.Resolver, a.cfg.Fetcher, a.d, hosts)
		a.fl = append(a.fl, a.rep.MTASTS.Findings...)
	}
	daneActive := false
	if !a.skip("dane") && ctx.Err() == nil {
		daneActive = a.dane(ctx)
	}
	if !a.skip("tls-rpt") && ctx.Err() == nil {
		res := a.rep.MTASTS
		if res == nil {
			res = &mtasts.Result{}
			a.rep.MTASTS = res
		}
		before := len(res.Findings)
		mtasts.AuditTLSRPT(ctx, a.cfg.Resolver, a.d, daneActive || res.Active(), res)
		a.fl = append(a.fl, res.Findings[before:]...)
	}
	if a.cfg.Prober != nil && ctx.Err() == nil && len(a.rep.MX) > 0 {
		a.smtp(ctx)
	}
}

func short(n string) string { return strings.TrimSuffix(n, ".") }

// mx resolves the MX RRset and the addresses of every exchanger. It
// returns false when the domain does not exist.
func (a *auditor) mx(ctx context.Context) bool {
	r := a.cfg.Resolver
	dom := a.rep.Domain
	ans, err := r.Lookup(ctx, a.d, dnswire.TypeMX)
	if err != nil {
		a.fl.Add("mx", finding.Unknown, dom, "MX lookup failed: %v", err)
		return true
	}
	if ans.NXDomain() {
		a.fl.Add("mx", finding.Critical, dom, "the domain does not exist (NXDOMAIN)")
		return false
	}
	a.rep.DNSSEC = ans.Secure
	if ans.Empty() {
		addr, _ := a.addresses(ctx, a.d)
		if len(addr) == 0 {
			a.fl.Add("mx", finding.Info, dom, "no MX and no address record: the domain cannot receive mail (publish a null MX \"0 .\" to make that explicit, RFC 7505)")
			return true
		}
		a.rep.ImplicitMX = true
		a.fl.Add("mx", finding.Warning, dom, "no MX record: senders fall back to the domain's own address (implicit MX); publish an MX, or a null MX if the domain takes no mail")
		h := &MXHost{Host: dom, addrs: addr}
		for _, x := range addr {
			h.Addresses = append(h.Addresses, x.String())
		}
		a.rep.MX = append(a.rep.MX, h)
		return true
	}
	var mxs []*dnswire.MX
	for _, rr := range ans.RRs {
		mxs = append(mxs, rr.Data.(*dnswire.MX))
	}
	sort.SliceStable(mxs, func(i, j int) bool {
		if mxs[i].Preference != mxs[j].Preference {
			return mxs[i].Preference < mxs[j].Preference
		}
		return mxs[i].Host < mxs[j].Host
	})
	for _, m := range mxs {
		if m.Host == "." {
			a.rep.NullMX = true
		}
	}
	if a.rep.NullMX {
		if len(mxs) > 1 {
			a.fl.Add("mx", finding.Critical, dom, "null MX (\".\") mixed with other MX records: invalid per RFC 7505 3.3, senders may bounce or deliver unpredictably")
		} else {
			if mxs[0].Preference != 0 {
				a.fl.Add("mx", finding.Info, dom, "null MX should have preference 0 (RFC 7505)")
			}
			a.fl.Add("mx", finding.Info, dom, "null MX: the domain explicitly accepts no mail (RFC 7505)")
			return true
		}
	}
	if a.skip("mx") {
		// Still need the host list for MTA-STS / DANE.
		for _, m := range mxs {
			if m.Host != "." {
				a.rep.MX = append(a.rep.MX, &MXHost{Preference: m.Preference, Host: short(m.Host), Addresses: []string{}})
			}
		}
		return true
	}
	resolved := 0
	v6 := false
	for _, m := range mxs {
		if m.Host == "." {
			continue
		}
		h := &MXHost{Preference: m.Preference, Host: short(m.Host), Addresses: []string{}}
		a.rep.MX = append(a.rep.MX, h)
		if _, err := netip.ParseAddr(h.Host); err == nil {
			a.fl.Add("mx", finding.Critical, h.Host, "MX target is an IP address literal: MX must name a host (RFC 5321 5.1); senders will not deliver")
			continue
		}
		addrs, cname := a.addresses(ctx, m.Host)
		h.addrs = addrs
		if cname != "" {
			h.CNAME = short(cname)
			a.fl.Add("mx", finding.Warning, h.Host, "MX target is an alias (CNAME to %s): forbidden by RFC 2181 10.3, some senders refuse it", h.CNAME)
		}
		for _, x := range addrs {
			h.Addresses = append(h.Addresses, x.String())
			if x.Is6() && !x.Is4In6() {
				v6 = true
			}
			if x.IsPrivate() || x.IsLoopback() || x.IsLinkLocalUnicast() || x.IsUnspecified() {
				a.fl.Add("mx", finding.Warning, h.Host, "resolves to non-routable address %s", x)
			}
		}
		if len(addrs) > 0 {
			resolved++
		} else {
			a.fl.Add("mx", finding.Warning, h.Host, "MX host has no A/AAAA record")
		}
	}
	if resolved == 0 && len(a.rep.MX) > 0 {
		a.fl.Add("mx", finding.Critical, dom, "no MX host resolves to an address: the domain cannot receive mail")
	}
	if resolved > 0 && !v6 {
		a.fl.Add("mx", finding.Info, dom, "no MX host has an IPv6 address")
	}
	return true
}

// addresses returns the A and AAAA addresses of host and the final CNAME
// target, if any.
func (a *auditor) addresses(ctx context.Context, host string) ([]netip.Addr, string) {
	var out []netip.Addr
	cname := ""
	for _, t := range []dnswire.Type{dnswire.TypeA, dnswire.TypeAAAA} {
		ans, err := a.cfg.Resolver.Lookup(ctx, host, t)
		if err != nil {
			a.fl.Add("mx", finding.Unknown, short(host), "%s lookup failed: %v", t, err)
			continue
		}
		if len(ans.CNAMEs) > 0 {
			cname = ans.CNAMEs[len(ans.CNAMEs)-1]
		}
		out = append(out, ans.Addrs()...)
	}
	return out, cname
}

func (a *auditor) nullMXAdvice() {
	dom := a.rep.Domain
	if s := a.rep.SPF; s != nil && (s.Record == "" || s.All != "-all" || s.Lookups > 0) {
		a.fl.Add("spf", finding.Info, dom, "domain takes no mail: \"v=spf1 -all\" also declares that it sends none")
	}
	if d := a.rep.DMARC; d != nil && d.Effective != "reject" {
		a.fl.Add("dmarc", finding.Info, dom, "domain takes no mail: p=reject is the usual policy for a domain that sends none")
	}
}

// dane checks the TLSA records of every MX host and returns true when DANE
// is in force for at least one of them.
func (a *auditor) dane(ctx context.Context) bool {
	active := 0
	withTLSA := 0
	for _, h := range a.rep.MX {
		if a.rep.ImplicitMX {
			break // RFC 7672 applies to MX hosts; skip the implicit case
		}
		name := "_25._tcp." + h.Host
		ans, err := a.cfg.Resolver.Lookup(ctx, name, dnswire.TypeTLSA)
		if err != nil {
			a.fl.Add("dane", finding.Unknown, h.Host, "TLSA lookup failed: %v", err)
			continue
		}
		if ans.Empty() {
			continue
		}
		withTLSA++
		h.TLSASecure = ans.Secure
		for _, rr := range ans.RRs {
			t := rr.Data.(*dnswire.TLSA)
			h.tlsa = append(h.tlsa, t)
			h.TLSA = append(h.TLSA, t.String())
		}
		switch {
		case !a.rep.DNSSEC:
			h.DANE = "insecure"
			a.fl.Add("dane", finding.Warning, h.Host, "TLSA records are published but the MX RRset of %s is not DNSSEC-validated (unsigned zone or non-validating resolver): DANE is not used", a.rep.Domain)
			continue
		case !ans.Secure:
			h.DANE = "insecure"
			a.fl.Add("dane", finding.Warning, h.Host, "TLSA records at %s are not DNSSEC-validated: senders ignore them", name)
			continue
		}
		usable := 0
		for _, t := range h.tlsa {
			if ok, why := dane.Usable(t); ok {
				usable++
			} else {
				a.fl.Add("dane", finding.Warning, h.Host, "TLSA %s: %s", t, why)
			}
		}
		if usable == 0 {
			h.DANE = "unusable"
			a.fl.Add("dane", finding.Warning, h.Host, "no usable TLSA record: DANE senders require STARTTLS but cannot authenticate the server (RFC 7672 2.2)")
			continue
		}
		h.DANE = "active"
		active++
	}
	if active > 0 && active < len(a.rep.MX) {
		a.fl.Add("dane", finding.Info, a.rep.Domain, "DANE protects %d of %d MX hosts: senders may still be downgraded via the others", active, len(a.rep.MX))
	}
	if withTLSA == 0 && a.rep.DNSSEC && len(a.rep.MX) > 0 && !a.rep.ImplicitMX {
		a.fl.Add("dane", finding.Info, a.rep.Domain, "the MX RRset is DNSSEC-signed but no MX host publishes TLSA records: DANE (RFC 7672) would authenticate inbound TLS")
	}
	return active > 0
}

// smtp probes every MX host concurrently and evaluates the results against
// DANE and MTA-STS.
func (a *auditor) smtp(ctx context.Context) {
	var wg sync.WaitGroup
	for _, h := range a.rep.MX {
		if len(h.addrs) == 0 {
			continue
		}
		wg.Add(1)
		go func(h *MXHost) {
			defer wg.Done()
			h.SMTP = a.cfg.Prober.Probe(ctx, h.Host, h.addrs)
		}(h)
	}
	wg.Wait()
	sts := a.rep.MTASTS
	stsActive := sts != nil && sts.Active()
	stsEnforce := sts != nil && sts.Enforced()
	now := a.cfg.Now()
	for _, h := range a.rep.MX {
		r := h.SMTP
		if r == nil {
			continue
		}
		daneOn := h.DANE == "active"
		strict := daneOn || stsEnforce
		if r.Error != "" && !r.STARTTLS {
			if r.Banner == "" {
				a.fl.Add("smtp", finding.Unknown, h.Host, "SMTP probe failed: %s (outbound port 25 is often filtered: run from a host allowed to send mail)", r.Error)
			} else {
				a.fl.Add("smtp", finding.Critical, h.Host, "SMTP dialog failed: %s", r.Error)
			}
			continue
		}
		if !r.STARTTLS {
			sev := finding.Warning
			if strict {
				sev = finding.Critical
			}
			a.fl.Add("smtp", sev, h.Host, "STARTTLS is not offered: mail to this host travels in clear text%s", map[bool]string{true: " and DANE/MTA-STS senders will not deliver", false: ""}[strict])
			continue
		}
		if r.Error != "" {
			sev := finding.Warning
			if strict {
				sev = finding.Critical
			}
			a.fl.Add("smtp", sev, h.Host, "STARTTLS failed: %s", r.Error)
			continue
		}
		if r.TLSVer < tls.VersionTLS12 {
			a.fl.Add("smtp", finding.Warning, h.Host, "negotiated %s: TLS 1.2 or later is expected", r.TLSVersion)
		}
		if daneOn {
			matched := false
			for _, t := range h.tlsa {
				if dane.Match(t, r.Chain) {
					matched = true
					break
				}
			}
			if matched {
				h.DANE = "valid"
			} else {
				h.DANE = "mismatch"
				a.fl.Add("dane", finding.Critical, h.Host, "no TLSA record matches the certificate presented on port 25 (%s): DANE senders defer all mail to this host", r.Subject)
			}
		}
		pkixReported := false
		if stsActive && !r.PKIXValid {
			sev := finding.Warning
			if stsEnforce {
				sev = finding.Critical
			}
			a.fl.Add("mta-sts", sev, h.Host, "certificate is not valid for MTA-STS (%s)%s", r.PKIXError, map[bool]string{true: ": MTA-STS senders will not deliver", false: ""}[stsEnforce])
			pkixReported = true
		}
		if r.NotAfter != nil {
			left := r.NotAfter.Sub(now)
			switch {
			case left <= 0 && !pkixReported:
				a.fl.Add("smtp", finding.Warning, h.Host, "certificate expired on %s", r.NotAfter.UTC().Format("2006-01-02"))
			case left > 0 && left < a.cfg.CertWarn:
				a.fl.Add("smtp", finding.Warning, h.Host, "certificate expires in %d days (%s)", int(left.Hours()/24), r.NotAfter.UTC().Format("2006-01-02"))
			}
		}
		if !r.PKIXValid && !stsActive && !daneOn {
			a.fl.Add("smtp", finding.Info, h.Host, "certificate is not PKIX-valid for this name (%s): acceptable for opportunistic TLS, blocks MTA-STS", r.PKIXError)
		}
	}
}

var checkOrder = map[string]int{"mx": 0, "spf": 1, "dmarc": 2, "dkim": 3, "mta-sts": 4, "tls-rpt": 5, "dane": 6, "smtp": 7, "audit": 8}

func sortFindings(fs finding.List) []finding.Finding {
	out := append([]finding.Finding{}, fs...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return checkOrder[out[i].Check] < checkOrder[out[j].Check]
	})
	return out
}

// Tag renders a severity as a fixed-width tag for text output.
func Tag(s finding.Severity) string {
	switch s {
	case finding.Critical:
		return "CRIT"
	case finding.Warning:
		return "WARN"
	case finding.Unknown:
		return "UNKN"
	case finding.Info:
		return "info"
	}
	return fmt.Sprint(s)
}
