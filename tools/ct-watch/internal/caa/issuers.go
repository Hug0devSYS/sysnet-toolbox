package caa

import (
	"sort"
	"strings"
)

// IssuerRule maps issuer names to CAA issuer-domain-names. Match is a
// case-insensitive substring of the issuer's O or CN attribute (or of the
// whole DN when the attributes are unknown).
type IssuerRule struct {
	Match   string   `json:"match"`
	Domains []string `json:"domains"`
}

// Builtin maps the issuing CAs most often seen in CT to the CAA
// identifiers published in their CP/CPS. Several brands share one CA
// operator, and CAs accept every identifier of their operator. Extend or
// override it with the policy file's "caa_identities".
var Builtin = []IssuerRule{
	{"Let's Encrypt", []string{"letsencrypt.org"}},
	{"Google Trust Services", []string{"pki.goog"}},
	{"Amazon", []string{"amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com"}},
	{"DigiCert", digicert},
	{"GeoTrust", digicert},
	{"RapidSSL", digicert},
	{"Thawte", digicert},
	{"Symantec", digicert},
	{"Encryption Everywhere", digicert},
	{"QuoVadis", digicert},
	{"Cloudflare", digicert},
	{"Microsoft Azure", []string{"microsoft.com", "digicert.com"}},
	{"Microsoft Corporation", []string{"microsoft.com", "digicert.com"}},
	{"Sectigo", sectigo},
	{"COMODO", sectigo},
	{"USERTrust", sectigo},
	{"ZeroSSL", append([]string{"zerossl.com"}, sectigo...)},
	{"GlobalSign", []string{"globalsign.com"}},
	{"GoDaddy", []string{"godaddy.com", "starfieldtech.com"}},
	{"Go Daddy", []string{"godaddy.com", "starfieldtech.com"}},
	{"Starfield", []string{"godaddy.com", "starfieldtech.com"}},
	{"Entrust", []string{"entrust.net", "affirmtrust.com"}},
	{"Buypass", []string{"buypass.com", "buypass.no"}},
	{"Certum", []string{"certum.pl", "certum.eu"}},
	{"Asseco", []string{"certum.pl", "certum.eu"}},
	{"SSL.com", []string{"ssl.com"}},
	{"HARICA", []string{"harica.gr"}},
	{"Hellenic Academic", []string{"harica.gr"}},
	{"Actalis", []string{"actalis.it"}},
	{"SwissSign", []string{"swisssign.com"}},
	{"IdenTrust", []string{"identrust.com"}},
	{"TrustAsia", []string{"trustasia.com"}},
	{"Telia", []string{"telia.com", "teliasonera.com"}},
}

var digicert = []string{"digicert.com", "symantec.com", "thawte.com", "geotrust.com", "rapidssl.com", "digitalcertvalidation.com", "digicert.ne.jp", "cybertrust.ne.jp", "quovadisglobal.com"}

var sectigo = []string{"sectigo.com", "comodoca.com", "comodo.com", "usertrust.com", "trust-provider.com"}

// Identify returns the CAA domains of an issuer. Domains already known
// from the CT source win; otherwise extra rules are tried first, then the
// built-in table. Every matching rule contributes (a Cloudflare-branded
// DigiCert CA matches two rules with the same answer).
func Identify(sourceDomains []string, org, cn, dn string, extra []IssuerRule) []string {
	if len(sourceDomains) > 0 {
		return normDomains(sourceDomains)
	}
	hay := []string{strings.ToLower(org), strings.ToLower(cn)}
	if org == "" && cn == "" {
		hay = []string{strings.ToLower(dn)}
	}
	var out []string
	match := func(rules []IssuerRule) {
		for _, r := range rules {
			m := strings.ToLower(r.Match)
			if m == "" {
				continue
			}
			for _, h := range hay {
				if h != "" && strings.Contains(h, m) {
					out = append(out, r.Domains...)
					break
				}
			}
		}
	}
	match(extra)
	if len(out) == 0 {
		match(Builtin)
	}
	return normDomains(out)
}

func normDomains(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range in {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}
