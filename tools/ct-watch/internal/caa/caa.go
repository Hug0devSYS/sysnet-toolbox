// Package caa evaluates CAA records (RFC 8659) for a certificate's names
// and maps certificate issuers to the CAA issuer-domain-names that
// identify their CA.
package caa

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/resolver"
)

// Status is the outcome of a CAA evaluation.
type Status string

// Statuses.
const (
	// Unrestricted: no relevant CAA RRset, or one without any issue /
	// issuewild property that applies: every CA may issue.
	Unrestricted Status = "unrestricted"
	// Authorised: the relevant RRset authorises one of the CA's domains.
	Authorised Status = "authorised"
	// NotAuthorised: the relevant RRset restricts issuance and none of the
	// CA's domains is listed (or issuance is forbidden altogether).
	NotAuthorised Status = "not-authorised"
	// UnknownCA: issuance is restricted but the CA's CAA domains are not
	// known, so authorisation cannot be decided.
	UnknownCA Status = "unknown-ca"
)

// Result describes the evaluation for one name.
type Result struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	// Owner is where the relevant RRset was found ("" when none).
	Owner string `json:"owner,omitempty"`
	// Property is "issue" or "issuewild".
	Property string `json:"property,omitempty"`
	// Allowed lists the issuer-domain-names the property authorises
	// (empty with a restricting property means no CA at all).
	Allowed []string `json:"allowed,omitempty"`
	// Reason is a short explanation for NotAuthorised.
	Reason string `json:"reason,omitempty"`
}

// knownTags are the CAA property tags defined by RFC 8659, RFC 8657,
// RFC 9495 and the CA/B Forum (issuemail, issuevmc, contactemail,
// contactphone). An unknown tag with the critical flag forbids issuance.
var knownTags = map[string]bool{
	"issue": true, "issuewild": true, "iodef": true, "issuemail": true,
	"issuevmc": true, "contactemail": true, "contactphone": true,
}

// Checker evaluates CAA through a resolver. Lookups are cached by the
// resolver.
type Checker struct {
	R resolver.Resolver
}

// RelevantSet returns the relevant CAA RRset for fqdn (RFC 8659 section
// 3): the first non-empty CAA RRset found while climbing from fqdn towards
// the root, excluding the root itself. It returns the owner name and the
// records; owner is "" when there is none.
func (c *Checker) RelevantSet(ctx context.Context, fqdn string) (string, []*dnswire.CAA, error) {
	name := dnswire.Fqdn(fqdn)
	for name != "." && name != "" {
		ans, err := c.R.Lookup(ctx, name, dnswire.TypeCAA)
		if err != nil {
			return "", nil, err
		}
		var recs []*dnswire.CAA
		for _, rr := range ans.RRs {
			if r, ok := rr.Data.(*dnswire.CAA); ok {
				recs = append(recs, r)
			}
		}
		if len(recs) > 0 {
			return strings.TrimSuffix(name, "."), recs, nil
		}
		name = dnswire.Parent(name)
	}
	return "", nil, nil
}

// IssuerDomain extracts the issuer-domain-name of an issue/issuewild value
// ("letsencrypt.org; validationmethods=dns-01" -> "letsencrypt.org"). An
// empty result means the value authorises no CA.
func IssuerDomain(value string) string {
	d, _, _ := strings.Cut(value, ";")
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

// Evaluate decides whether a CA identified by caDomains may issue for name
// (a DNS name, possibly a wildcard "*.example.com") under the current CAA
// records.
func (c *Checker) Evaluate(ctx context.Context, name string, caDomains []string) (*Result, error) {
	wildcard := strings.HasPrefix(name, "*.")
	lookup := strings.TrimPrefix(name, "*.")
	owner, recs, err := c.RelevantSet(ctx, lookup)
	if err != nil {
		return nil, fmt.Errorf("CAA lookup for %s: %w", lookup, err)
	}
	res := &Result{Name: name, Owner: owner}
	if owner == "" {
		res.Status = Unrestricted
		return res, nil
	}
	for _, r := range recs {
		if r.Critical() && !knownTags[strings.ToLower(r.Tag)] {
			res.Status = NotAuthorised
			res.Reason = fmt.Sprintf("unknown critical property %q at %s forbids issuance", r.Tag, owner)
			return res, nil
		}
	}
	collect := func(tag string) ([]string, bool) {
		var out []string
		found := false
		for _, r := range recs {
			if strings.EqualFold(r.Tag, tag) {
				found = true
				if d := IssuerDomain(r.Value); d != "" {
					out = append(out, d)
				}
			}
		}
		return out, found
	}
	prop := "issue"
	allowed, found := collect("issue")
	if wildcard {
		if w, ok := collect("issuewild"); ok {
			prop, allowed, found = "issuewild", w, true
		}
	}
	if !found {
		res.Status = Unrestricted
		return res, nil
	}
	sort.Strings(allowed)
	res.Property = prop
	res.Allowed = dedupe(allowed)
	if len(res.Allowed) == 0 {
		res.Status = NotAuthorised
		res.Reason = fmt.Sprintf("%s at %s forbids issuance by any CA", prop, owner)
		return res, nil
	}
	if len(caDomains) == 0 {
		res.Status = UnknownCA
		return res, nil
	}
	for _, a := range res.Allowed {
		for _, d := range caDomains {
			if strings.EqualFold(a, d) {
				res.Status = Authorised
				return res, nil
			}
		}
	}
	res.Status = NotAuthorised
	res.Reason = fmt.Sprintf("%s at %s allows %s", prop, owner, strings.Join(res.Allowed, ", "))
	return res, nil
}

func dedupe(l []string) []string {
	var out []string
	for i, s := range l {
		if i == 0 || s != l[i-1] {
			out = append(out, s)
		}
	}
	return out
}
