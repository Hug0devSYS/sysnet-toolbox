// Package policy loads ct-watch's policy file and matches names and
// issuers against it.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/caa"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/ct"
)

// Policy is what the owner of the domains expects to find in CT.
type Policy struct {
	// Domains to watch (registered domains or subdomains).
	Domains []string `json:"domains"`
	// IncludeSubdomains defaults to true.
	IncludeSubdomains *bool `json:"include_subdomains,omitempty"`
	// AllowedIssuers: a certificate from any other issuer is CRITICAL.
	// Each entry is a case-insensitive substring of the issuer's O, CN,
	// Cert Spotter friendly name or DN, or "caa:<domain>" to match the
	// CA's CAA identity. Empty: no issuer allow-list.
	AllowedIssuers []string `json:"allowed_issuers,omitempty"`
	// ExpectedNames: patterns of the names that may appear in
	// certificates ("www.example.com", "*.example.com" = exactly one
	// label, "**.example.com" = any depth). Empty: no name inventory.
	ExpectedNames []string `json:"expected_names,omitempty"`
	// IgnoreNames: names (same patterns) that are not watched at all,
	// e.g. subdomains delegated to another team or a SaaS provider. A
	// certificate whose in-scope names are all ignored is skipped.
	IgnoreNames []string `json:"ignore_names,omitempty"`
	// CAAIdentities extends the built-in issuer -> CAA domain table.
	CAAIdentities []caa.IssuerRule `json:"caa_identities,omitempty"`
	// CheckCAA defaults to true.
	CheckCAA *bool `json:"check_caa,omitempty"`
}

// Load reads a policy file. Unknown keys are rejected so that typos do
// not silently disable a check.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &p, nil
}

// Validate normalises the policy and checks its patterns.
func (p *Policy) Validate() error {
	var doms []string
	for _, d := range p.Domains {
		n := ct.NormName(d)
		if n == "" || strings.Contains(n, "*") || !strings.Contains(n, ".") {
			return fmt.Errorf("invalid domain %q (expected a DNS name such as example.com)", d)
		}
		doms = append(doms, n)
	}
	p.Domains = doms
	for _, l := range [][]string{p.ExpectedNames, p.IgnoreNames} {
		for i, pat := range l {
			n, err := normPattern(pat)
			if err != nil {
				return err
			}
			l[i] = n
		}
	}
	for i, a := range p.AllowedIssuers {
		a = strings.TrimSpace(a)
		if a == "" || a == "caa:" {
			return errors.New("empty allowed_issuers entry")
		}
		p.AllowedIssuers[i] = a
	}
	for _, r := range p.CAAIdentities {
		if strings.TrimSpace(r.Match) == "" || len(r.Domains) == 0 {
			return errors.New(`caa_identities entries need "match" and "domains"`)
		}
	}
	return nil
}

func normPattern(p string) (string, error) {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p), "."))
	rest := s
	switch {
	case strings.HasPrefix(s, "**."):
		rest = s[3:]
	case strings.HasPrefix(s, "*."):
		rest = s[2:]
	}
	if ct.NormName(rest) == "" || strings.Contains(rest, "*") {
		return "", fmt.Errorf("invalid name pattern %q (use name, *.name or **.name)", p)
	}
	return s, nil
}

// Subdomains returns IncludeSubdomains with its default.
func (p *Policy) Subdomains() bool { return p.IncludeSubdomains == nil || *p.IncludeSubdomains }

// CAAEnabled returns CheckCAA with its default.
func (p *Policy) CAAEnabled() bool { return p.CheckCAA == nil || *p.CheckCAA }

// MatchName reports whether a certificate name matches pattern:
//   - "a.example.com" matches itself;
//   - "*.example.com" matches names with exactly one more label, including
//     the wildcard name "*.example.com" itself;
//   - "**.example.com" matches every name below example.com at any depth
//     (wildcards included), but not example.com.
func MatchName(pattern, name string) bool {
	if pattern == name {
		return true
	}
	switch {
	case strings.HasPrefix(pattern, "**."):
		return strings.HasSuffix(name, pattern[2:])
	case strings.HasPrefix(pattern, "*."):
		suffix := pattern[1:]
		if !strings.HasSuffix(name, suffix) {
			return false
		}
		head := strings.TrimSuffix(name, suffix)
		return head != "" && !strings.Contains(head, ".")
	}
	return false
}

// MatchAny reports whether name matches one of the patterns.
func MatchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if MatchName(p, name) {
			return true
		}
	}
	return false
}

// IssuerAllowed reports whether the certificate's issuer is in the
// allow-list, given the CA's CAA domains. It also returns the entry that
// matched.
func (p *Policy) IssuerAllowed(c *ct.Cert, caaDomains []string) (bool, string) {
	fields := []string{c.IssuerOrg, c.IssuerCN, c.IssuerFriendly, c.Issuer}
	for _, a := range p.AllowedIssuers {
		if d, ok := strings.CutPrefix(strings.ToLower(a), "caa:"); ok {
			for _, x := range caaDomains {
				if strings.EqualFold(x, strings.TrimSuffix(d, ".")) {
					return true, a
				}
			}
			continue
		}
		la := strings.ToLower(a)
		for _, f := range fields {
			if f != "" && strings.Contains(strings.ToLower(f), la) {
				return true, a
			}
		}
	}
	return false, ""
}
