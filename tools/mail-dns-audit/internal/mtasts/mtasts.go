// Package mtasts checks SMTP MTA Strict Transport Security (RFC 8461):
// the _mta-sts TXT record, the HTTPS policy file and its coverage of the
// domain's MX hosts; and the SMTP TLS Reporting record (RFC 8460).
package mtasts

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/resolver"
)

const (
	check       = "mta-sts"
	checkTLSRPT = "tls-rpt"
	// maxPolicySize bounds the policy body (RFC 8461 does not set a limit;
	// real policies are a few hundred bytes).
	maxPolicySize = 64 << 10
	// MaxAge is the largest max_age allowed (RFC 8461 3.2).
	MaxAge = 31557600
)

// Policy is a parsed MTA-STS policy file.
type Policy struct {
	Mode   string   `json:"mode"`
	MaxAge int      `json:"max_age"`
	MX     []string `json:"mx"`
}

// ParsePolicy parses an MTA-STS policy (RFC 8461 3.2). Unknown keys are
// ignored; lines may end with CRLF or LF.
func ParsePolicy(body string) (*Policy, error) {
	p := &Policy{MaxAge: -1}
	version := ""
	seen := map[string]bool{}
	for i, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		line = strings.TrimRight(line, " \t\r")
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("line %d: missing ':'", i+1)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if k != "mx" && seen[k] {
			return nil, fmt.Errorf("line %d: duplicate key %q", i+1, k)
		}
		seen[k] = true
		switch k {
		case "version":
			version = v
		case "mode":
			switch v {
			case "enforce", "testing", "none":
				p.Mode = v
			default:
				return nil, fmt.Errorf("line %d: invalid mode %q", i+1, v)
			}
		case "max_age":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > MaxAge || len(v) > 10 {
				return nil, fmt.Errorf("line %d: invalid max_age %q (0-%d)", i+1, v, MaxAge)
			}
			p.MaxAge = n
		case "mx":
			if err := checkPattern(v); err != nil {
				return nil, fmt.Errorf("line %d: %v", i+1, err)
			}
			p.MX = append(p.MX, strings.ToLower(strings.TrimSuffix(v, ".")))
		}
	}
	switch {
	case version != "STSv1":
		return nil, fmt.Errorf("version must be STSv1, got %q", version)
	case p.Mode == "":
		return nil, errors.New("missing mode")
	case p.MaxAge < 0:
		return nil, errors.New("missing max_age")
	case len(p.MX) == 0 && p.Mode != "none":
		return nil, errors.New("no mx pattern")
	}
	return p, nil
}

func checkPattern(v string) error {
	d := strings.TrimPrefix(v, "*.")
	if d == "" || strings.ContainsAny(d, "* \t") || strings.Contains(d, "..") || strings.HasPrefix(d, ".") {
		return fmt.Errorf("invalid mx pattern %q (a wildcard may only be the whole leftmost label)", v)
	}
	return nil
}

// Matches reports whether host matches an mx pattern: exactly, or with a
// leading "*." matching one single label (RFC 8461 4.1).
func Matches(pattern, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	pattern = strings.ToLower(strings.TrimSuffix(pattern, "."))
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		label, parent, ok := strings.Cut(host, ".")
		return ok && label != "" && parent == rest
	}
	return host == pattern
}

// Fetcher retrieves a policy file.
type Fetcher interface {
	Fetch(ctx context.Context, domain string) (*Fetched, error)
}

// Fetched is a raw HTTP policy response.
type Fetched struct {
	URL         string
	Status      int
	ContentType string
	Body        string
}

// HTTPFetcher fetches https://mta-sts.<domain>/.well-known/mta-sts.txt
// with certificate verification and without following redirects (RFC 8461
// 3.3).
type HTTPFetcher struct {
	Client  *http.Client
	Timeout time.Duration
}

// NewHTTPFetcher returns a fetcher with the given timeout.
func NewHTTPFetcher(timeout time.Duration, transport http.RoundTripper) *HTTPFetcher {
	return &HTTPFetcher{Timeout: timeout, Client: &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

// Fetch implements Fetcher.
func (h *HTTPFetcher) Fetch(ctx context.Context, domain string) (*Fetched, error) {
	if h.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, h.Timeout)
		defer cancel()
	}
	u := "https://mta-sts." + domain + "/.well-known/mta-sts.txt"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "mail-dns-audit (MTA-STS policy check)")
	resp, err := h.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicySize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxPolicySize {
		return nil, fmt.Errorf("policy larger than %d bytes", maxPolicySize)
	}
	f := &Fetched{URL: u, Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"), Body: string(body)}
	if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode/100 == 3 {
		f.Body = loc
	}
	return f, nil
}

// Result is the outcome of the MTA-STS / TLS-RPT audit.
type Result struct {
	TXT    string  `json:"txt,omitempty"`
	ID     string  `json:"id,omitempty"`
	URL    string  `json:"policy_url,omitempty"`
	Policy *Policy `json:"policy,omitempty"`
	// TLSRPT is the TLS-RPT record and RUA its destinations.
	TLSRPT   string       `json:"tls_rpt,omitempty"`
	RUA      []string     `json:"tls_rpt_rua,omitempty"`
	Findings finding.List `json:"-"`
}

// Active reports whether a usable policy in testing or enforce mode exists.
func (r *Result) Active() bool {
	return r.Policy != nil && r.TXT != "" && (r.Policy.Mode == "enforce" || r.Policy.Mode == "testing")
}

// Enforced reports whether the policy is in enforce mode.
func (r *Result) Enforced() bool { return r.Active() && r.Policy.Mode == "enforce" }

// Audit checks MTA-STS for domain against its MX host names. The policy is
// fetched even without a TXT record, to detect a forgotten TXT record.
func Audit(ctx context.Context, r resolver.Resolver, f Fetcher, domain string, mxHosts []string) *Result {
	res := &Result{}
	d := strings.TrimSuffix(dnswire.CanonicalName(domain), ".")
	ans, err := r.Lookup(ctx, "_mta-sts."+d, dnswire.TypeTXT)
	if err != nil {
		res.Findings.Add(check, finding.Unknown, d, "lookup of _mta-sts.%s failed: %v", d, err)
		return res
	}
	var recs []string
	for _, s := range ans.TXT() {
		if strings.HasPrefix(s, "v=STSv1") {
			recs = append(recs, s)
		}
	}
	switch len(recs) {
	case 0:
	case 1:
		res.TXT = recs[0]
		id, err := parseTXT(recs[0])
		if err != nil {
			res.Findings.Add(check, finding.Critical, d, "invalid _mta-sts record %q: %v (senders ignore the policy)", recs[0], err)
			return res
		}
		res.ID = id
	default:
		res.Findings.Add(check, finding.Critical, d, "%d _mta-sts TXT records: senders must ignore them all (RFC 8461 3.1)", len(recs))
		return res
	}

	fetched, err := f.Fetch(ctx, d)
	if fetched != nil {
		res.URL = fetched.URL
	}
	pol, perr := policyFrom(fetched, err)
	if res.TXT == "" {
		if perr == nil {
			res.Policy = pol
			res.Findings.Add(check, finding.Warning, d, "a policy is published at mta-sts.%s but the _mta-sts TXT record is missing: senders never fetch it", d)
		}
		return res
	}
	if perr != nil {
		res.Findings.Add(check, finding.Critical, d, "_mta-sts record present but the policy cannot be used: %v", perr)
		return res
	}
	res.Policy = pol
	if fetched.ContentType != "" {
		if mt, _, err := mime.ParseMediaType(fetched.ContentType); err != nil || mt != "text/plain" {
			res.Findings.Add(check, finding.Warning, d, "policy served as %q instead of text/plain (RFC 8461 3.2)", fetched.ContentType)
		}
	} else {
		res.Findings.Add(check, finding.Warning, d, "policy served without a Content-Type (RFC 8461 3.2 requires text/plain)")
	}
	switch pol.Mode {
	case "none":
		res.Findings.Add(check, finding.Info, d, "policy mode is none (policy withdrawn)")
		return res
	case "testing":
		res.Findings.Add(check, finding.Info, d, "policy mode is testing: TLS failures are reported (TLS-RPT) but mail is still delivered")
	}
	if pol.MaxAge < 86400 {
		res.Findings.Add(check, finding.Warning, d, "max_age=%d is under one day: senders re-fetch constantly and are exposed to downgrade between fetches (weeks are recommended)", pol.MaxAge)
	}
	sev := finding.Warning
	if pol.Mode == "enforce" {
		sev = finding.Critical
	}
	for _, h := range mxHosts {
		ok := false
		for _, p := range pol.MX {
			if Matches(p, h) {
				ok = true
				break
			}
		}
		if !ok {
			res.Findings.Add(check, sev, h, "MX host is not covered by any mx pattern of the policy (%s): MTA-STS senders will not deliver to it", strings.Join(pol.MX, ", "))
		}
	}
	return res
}

func parseTXT(s string) (string, error) {
	id := ""
	for _, part := range strings.Split(s, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			if strings.TrimSpace(part) == "" {
				continue
			}
			return "", fmt.Errorf("field %q has no value", part)
		}
		if strings.TrimSpace(k) == "id" {
			id = strings.TrimSpace(v)
		}
	}
	if id == "" || len(id) > 32 {
		return "", errors.New("id must be 1 to 32 alphanumeric characters")
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return "", errors.New("id must be 1 to 32 alphanumeric characters")
		}
	}
	return id, nil
}

func policyFrom(f *Fetched, err error) (*Policy, error) {
	if err != nil {
		return nil, fmt.Errorf("fetch failed: %v", err)
	}
	switch {
	case f.Status/100 == 3:
		return nil, fmt.Errorf("HTTP %d redirect to %s (redirects are not followed, RFC 8461 3.3)", f.Status, f.Body)
	case f.Status != http.StatusOK:
		return nil, fmt.Errorf("HTTP %d from %s", f.Status, f.URL)
	}
	p, err := ParsePolicy(f.Body)
	if err != nil {
		return nil, fmt.Errorf("invalid policy at %s: %v", f.URL, err)
	}
	return p, nil
}

// AuditTLSRPT checks the SMTP TLS Reporting record of domain. needed is
// true when MTA-STS or DANE is in use, which makes a missing record a
// warning instead of an informational note.
func AuditTLSRPT(ctx context.Context, r resolver.Resolver, domain string, needed bool, res *Result) {
	d := strings.TrimSuffix(dnswire.CanonicalName(domain), ".")
	ans, err := r.Lookup(ctx, "_smtp._tls."+d, dnswire.TypeTXT)
	if err != nil {
		res.Findings.Add(checkTLSRPT, finding.Unknown, d, "lookup of _smtp._tls.%s failed: %v", d, err)
		return
	}
	var recs []string
	for _, s := range ans.TXT() {
		if strings.HasPrefix(s, "v=TLSRPTv1") {
			recs = append(recs, s)
		}
	}
	switch len(recs) {
	case 0:
		if needed {
			res.Findings.Add(checkTLSRPT, finding.Warning, d, "no TLS-RPT record (_smtp._tls.%s): MTA-STS/DANE delivery failures will go unnoticed", d)
		} else {
			res.Findings.Add(checkTLSRPT, finding.Info, d, "no TLS-RPT record (_smtp._tls.%s)", d)
		}
		return
	case 1:
	default:
		res.Findings.Add(checkTLSRPT, finding.Critical, d, "%d TLS-RPT records: reporters must ignore them all (RFC 8460 3)", len(recs))
		return
	}
	res.TLSRPT = recs[0]
	rua, err := parseTLSRPT(recs[0])
	if err != nil {
		res.Findings.Add(checkTLSRPT, finding.Critical, d, "invalid TLS-RPT record: %v", err)
		return
	}
	res.RUA = rua
}

func parseTLSRPT(s string) ([]string, error) {
	var rua []string
	seen := false
	for i, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("field %q has no value", part)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if i == 0 {
			if k != "v" || v != "TLSRPTv1" {
				return nil, errors.New("must start with v=TLSRPTv1")
			}
			continue
		}
		if k != "rua" {
			continue
		}
		if seen {
			return nil, errors.New("duplicate rua")
		}
		seen = true
		for _, u := range strings.Split(v, ",") {
			u = strings.TrimSpace(u)
			lu := strings.ToLower(u)
			switch {
			case strings.HasPrefix(lu, "mailto:") && strings.Contains(u, "@"):
			case strings.HasPrefix(lu, "https://") && len(u) > len("https://"):
			default:
				return nil, fmt.Errorf("invalid rua URI %q (mailto: or https:)", u)
			}
			rua = append(rua, u)
		}
	}
	if len(rua) == 0 {
		return nil, errors.New("missing rua")
	}
	return rua, nil
}
