// Package dkim looks up and checks DKIM public key records (RFC 6376
// section 3.6.1, RFC 8301, RFC 8463) for a list of selectors.
package dkim

import (
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/resolver"
)

const check = "dkim"

// CommonSelectors are probed when no selector is given. Selectors cannot
// be enumerated through DNS, so this only finds keys with usual names
// (Microsoft 365, Google Workspace, common MTAs and email providers).
var CommonSelectors = []string{
	"selector1", "selector2", "google", "default", "dkim", "mail", "k1", "k2", "k3",
	"s1", "s2", "smtp", "email", "mx", "key1", "key2", "sig1", "dkim1", "mandrill",
	"pm", "protonmail", "protonmail2", "protonmail3", "zoho", "fm1", "fm2", "fm3", "everlytickey1",
}

// Key is a parsed DKIM key record.
type Key struct {
	Selector string `json:"selector"`
	// CNAME is the target when the selector is delegated (e.g. to an ESP).
	CNAME   string `json:"cname,omitempty"`
	KeyType string `json:"key_type,omitempty"`
	Bits    int    `json:"bits,omitempty"`
	Revoked bool   `json:"revoked,omitempty"`
	Testing bool   `json:"testing,omitempty"`
	Error   string `json:"error,omitempty"`
}

// ParseKey parses a DKIM key record.
func ParseKey(txt string) (*Key, error) {
	k := &Key{KeyType: "rsa"}
	tags := map[string]string{}
	for i, part := range strings.Split(txt, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, val, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("tag %q has no value", part)
		}
		name = strings.TrimSpace(name)
		if _, dup := tags[name]; dup {
			return nil, fmt.Errorf("duplicate tag %q", name)
		}
		tags[name] = strings.TrimSpace(val)
		if name == "v" && i != 0 {
			return nil, errors.New("\"v\" must be the first tag")
		}
	}
	if v, ok := tags["v"]; ok && v != "DKIM1" {
		return nil, fmt.Errorf("unsupported version v=%s", v)
	}
	if kt, ok := tags["k"]; ok {
		k.KeyType = strings.ToLower(kt)
	}
	for _, f := range strings.Split(tags["t"], ":") {
		if strings.TrimSpace(f) == "y" {
			k.Testing = true
		}
	}
	if h, ok := tags["h"]; ok {
		sha256 := false
		for _, a := range strings.Split(h, ":") {
			if strings.TrimSpace(a) == "sha256" {
				sha256 = true
			}
		}
		if !sha256 {
			return k, fmt.Errorf("h=%s does not allow sha256 (rsa-sha1 is obsolete, RFC 8301)", h)
		}
	}
	p, ok := tags["p"]
	if !ok {
		return nil, errors.New("missing p= tag")
	}
	p = strings.Join(strings.Fields(p), "")
	if p == "" {
		k.Revoked = true
		return k, nil
	}
	der, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return k, fmt.Errorf("p= is not valid base64: %v", err)
	}
	switch k.KeyType {
	case "rsa":
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			// Some signers publish a bare PKCS#1 RSAPublicKey.
			if rk, err2 := x509.ParsePKCS1PublicKey(der); err2 == nil {
				k.Bits = rk.N.BitLen()
				return k, nil
			}
			return k, fmt.Errorf("p= is not an RSA public key: %v", err)
		}
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return k, fmt.Errorf("k=rsa but p= holds a %T", pub)
		}
		k.Bits = rk.N.BitLen()
	case "ed25519":
		if len(der) != ed25519.PublicKeySize {
			return k, fmt.Errorf("ed25519 key is %d bytes, want %d", len(der), ed25519.PublicKeySize)
		}
		k.Bits = 256
	default:
		return k, fmt.Errorf("unknown key type k=%s", k.KeyType)
	}
	return k, nil
}

// Result is the outcome of the DKIM audit of one domain.
type Result struct {
	Keys     []*Key       `json:"keys"`
	Probed   int          `json:"selectors_probed"`
	Findings finding.List `json:"-"`
}

// Audit looks up the given selectors (reporting missing ones) and, when
// probe is true, the common selectors (silently skipping missing ones).
func Audit(ctx context.Context, r resolver.Resolver, domain string, selectors []string, probe bool) *Result {
	res := &Result{Keys: []*Key{}}
	d := strings.TrimSuffix(dnswire.CanonicalName(domain), ".")
	explicit := map[string]bool{}
	var list []string
	for _, s := range selectors {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !explicit[s] {
			explicit[s] = true
			list = append(list, s)
		}
	}
	noTree := false
	if probe {
		// RFC 8020: NXDOMAIN at _domainkey means no selector exists below.
		ans, err := r.Lookup(ctx, "_domainkey."+d, dnswire.TypeTXT)
		if err == nil && ans.NXDomain() {
			probe, noTree = false, true
		}
	}
	if probe {
		for _, s := range CommonSelectors {
			if !explicit[s] {
				list = append(list, s)
			}
		}
	}
	for _, sel := range list {
		if ctx.Err() != nil {
			break
		}
		res.Probed++
		name := sel + "._domainkey." + d
		ans, err := r.Lookup(ctx, name, dnswire.TypeTXT)
		if err != nil {
			if explicit[sel] {
				res.Findings.Add(check, finding.Unknown, name, "lookup failed: %v", err)
			}
			continue
		}
		var recs []string
		for _, s := range ans.TXT() {
			if strings.Contains(s, "p=") {
				recs = append(recs, s)
			}
		}
		if len(recs) == 0 {
			if explicit[sel] {
				res.Findings.Add(check, finding.Critical, name, "selector %q has no DKIM key: mail signed with it fails DKIM", sel)
			}
			continue
		}
		key := &Key{Selector: sel}
		if len(ans.CNAMEs) > 0 {
			key.CNAME = strings.TrimSuffix(ans.CNAMEs[len(ans.CNAMEs)-1], ".")
		}
		if len(recs) > 1 {
			key.Error = "several key records"
			res.Findings.Add(check, finding.Critical, name, "%d key records for selector %q: verifiers may pick any (RFC 6376 3.6.2.2)", len(recs), sel)
			res.Keys = append(res.Keys, key)
			continue
		}
		parsed, err := ParseKey(recs[0])
		if parsed != nil {
			parsed.Selector, parsed.CNAME = key.Selector, key.CNAME
			key = parsed
		}
		if err != nil {
			key.Error = err.Error()
			res.Findings.Add(check, finding.Critical, name, "invalid key record: %v", err)
			res.Keys = append(res.Keys, key)
			continue
		}
		res.Keys = append(res.Keys, key)
		switch {
		case key.Revoked:
			sev := finding.Info
			if explicit[sel] {
				sev = finding.Warning
			}
			res.Findings.Add(check, sev, name, "selector %q is revoked (empty p=)", sel)
		case key.KeyType == "rsa" && key.Bits < 1024:
			res.Findings.Add(check, finding.Critical, name, "RSA key of %d bits: verifiers must reject keys under 1024 bits (RFC 8301)", key.Bits)
		case key.KeyType == "rsa" && key.Bits < 2048:
			res.Findings.Add(check, finding.Warning, name, "RSA key of %d bits: rotate to 2048 bits (RFC 8301 recommends at least 2048)", key.Bits)
		}
		if key.Testing {
			res.Findings.Add(check, finding.Warning, name, "t=y (testing): verifiers may treat signatures as unsigned")
		}
	}
	active := 0
	for _, k := range res.Keys {
		if !k.Revoked && k.Error == "" {
			active++
		}
	}
	switch {
	case active > 0 || len(explicit) > 0:
	case noTree:
		res.Findings.Add(check, finding.Info, d, "no DKIM key: _domainkey.%s does not exist (NXDOMAIN)", d)
	default:
		res.Findings.Add(check, finding.Info, d, "no DKIM key found among %d common selectors (selectors cannot be listed through DNS; pass --dkim-selector to check yours)", res.Probed)
	}
	return res
}
