// Package ct collects the certificates logged in Certificate Transparency
// for a set of domains, from crt.sh or the SSLMate Cert Spotter API, or
// from saved files, and normalises them into one model.
package ct

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"net"
	"sort"
	"strings"
	"time"
)

// Cert is one certificate (or precertificate) issuance as seen in CT. A
// precertificate and its final certificate share issuer and serial number
// and are merged into one Cert.
type Cert struct {
	// Key identifies the issuance across sources and runs: "serial:<hex>"
	// when the serial number is known, otherwise a source-specific key.
	Key string `json:"key"`
	// Sources lists where the issuance was seen ("crtsh:<id>",
	// "certspotter:<id>", "file:<path>").
	Sources []string `json:"sources"`
	// Issuer is the issuer distinguished name as reported by the source.
	Issuer string `json:"issuer"`
	// IssuerOrg and IssuerCN are extracted from Issuer (best effort).
	IssuerOrg string `json:"issuer_org,omitempty"`
	IssuerCN  string `json:"issuer_cn,omitempty"`
	// IssuerFriendly is Cert Spotter's friendly CA name, when known.
	IssuerFriendly string `json:"issuer_friendly,omitempty"`
	// IssuerCAADomains are the CAA issuer-domain-names that identify the
	// CA, when the source knows them (Cert Spotter).
	IssuerCAADomains []string `json:"issuer_caa_domains,omitempty"`
	// Serial is the serial number in upper-case hexadecimal without
	// leading zeros (the format used by tlsaudit), or "" when unknown.
	Serial string `json:"serial,omitempty"`
	// DNSNames are the DNS names of the certificate (SAN dNSName and a
	// DNS-like subject CN), lower case, sorted, without duplicates.
	DNSNames []string `json:"dns_names"`
	// IPAddresses are iPAddress SANs, when the source provides them.
	IPAddresses []string  `json:"ip_addresses,omitempty"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	// LoggedAt is the earliest CT log entry timestamp known for the
	// issuance (crt.sh), zero when unknown.
	LoggedAt time.Time `json:"logged_at,omitempty"`
	// CertSHA256 is the SHA-256 of the final certificate DER, when known.
	CertSHA256 string `json:"cert_sha256,omitempty"`
	// SPKISHA256 is the SHA-256 of the SubjectPublicKeyInfo, when known.
	SPKISHA256 string `json:"spki_sha256,omitempty"`
	// Revoked is set when the source reports a revocation.
	Revoked bool `json:"revoked,omitempty"`
}

// Validity returns the certificate's validity period, inclusive of both
// bounds as defined by RFC 5280 section 4.1.2.5.
func (c *Cert) Validity() time.Duration { return c.NotAfter.Sub(c.NotBefore) + time.Second }

// IssuerLabel is a short, human-readable issuer name.
func (c *Cert) IssuerLabel() string {
	switch {
	case c.IssuerOrg != "" && c.IssuerCN != "":
		return c.IssuerOrg + " / " + c.IssuerCN
	case c.IssuerFriendly != "":
		return c.IssuerFriendly
	case c.IssuerCN != "":
		return c.IssuerCN
	case c.IssuerOrg != "":
		return c.IssuerOrg
	}
	return c.Issuer
}

// NormSerial normalises a serial number written in hexadecimal (with or
// without colons, "0x" or leading zeros) to tlsaudit's format: upper case,
// no leading zeros. It returns "" for anything that is not hexadecimal.
func NormSerial(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	s = strings.NewReplacer(":", "", " ", "", "-", "").Replace(s)
	if s == "" {
		return ""
	}
	n, ok := new(big.Int).SetString(s, 16)
	if !ok || n.Sign() < 0 {
		return ""
	}
	return strings.ToUpper(n.Text(16))
}

// NormName normalises a DNS name: lower case, no trailing dot, trimmed.
// It returns "" for strings that cannot be DNS names (e-mail addresses,
// URIs, spaces).
func NormName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 || strings.ContainsAny(s, "@/: \t\\") {
		return ""
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 {
			return ""
		}
	}
	return s
}

// LooksLikeIP reports whether s parses as an IP address.
func LooksLikeIP(s string) bool { return net.ParseIP(s) != nil }

func normNames(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range in {
		n = NormName(n)
		if n == "" || seen[n] || LooksLikeIP(n) {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// dnParts extracts O and CN from an RFC 4514/2253 or OpenSSL-style
// distinguished name ("C=US, O=Let's Encrypt, CN=R3" or
// "CN=R3,O=Let's Encrypt,C=US"). Escaped commas are honoured.
func dnParts(dn string) (org, cn string) {
	var parts []string
	var cur strings.Builder
	esc := false
	quoted := false
	for _, r := range dn {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
		case r == '\\':
			esc = true
		case r == '"':
			quoted = !quoted
		case (r == ',' || r == ';' || r == '/') && !quoted:
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	parts = append(parts, cur.String())
	for _, p := range parts {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "O", "2.5.4.10":
			if org == "" {
				org = strings.TrimSpace(v)
			}
		case "CN", "2.5.4.3":
			if cn == "" {
				cn = strings.TrimSpace(v)
			}
		}
	}
	return org, cn
}

// FromX509 builds a Cert from a parsed (pre)certificate.
func FromX509(c *x509.Certificate, source string) *Cert {
	names := append([]string(nil), c.DNSNames...)
	if cn := c.Subject.CommonName; cn != "" && NormName(cn) != "" && strings.Contains(cn, ".") {
		names = append(names, cn)
	}
	var ips []string
	for _, ip := range c.IPAddresses {
		ips = append(ips, ip.String())
	}
	spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	out := &Cert{
		Sources:     []string{source},
		Issuer:      c.Issuer.String(),
		IssuerCN:    c.Issuer.CommonName,
		Serial:      NormSerial(c.SerialNumber.Text(16)),
		DNSNames:    normNames(names),
		IPAddresses: ips,
		NotBefore:   c.NotBefore.UTC(),
		NotAfter:    c.NotAfter.UTC(),
		SPKISHA256:  hex.EncodeToString(spki[:]),
	}
	if len(c.Issuer.Organization) > 0 {
		out.IssuerOrg = c.Issuer.Organization[0]
	}
	if !IsPrecert(c) {
		sum := sha256.Sum256(c.Raw)
		out.CertSHA256 = hex.EncodeToString(sum[:])
	}
	out.setKey("")
	return out
}

// precertPoison is the CT precertificate poison extension (RFC 6962 3.1).
const precertPoison = "1.3.6.1.4.1.11129.2.4.3"

// IsPrecert reports whether c carries the CT poison extension.
func IsPrecert(c *x509.Certificate) bool {
	for _, e := range c.Extensions {
		if e.Id.String() == precertPoison {
			return true
		}
	}
	return false
}

// setKey sets Key from the serial number, or from fallback when the
// serial number is unknown.
func (c *Cert) setKey(fallback string) {
	switch {
	case c.Serial != "":
		c.Key = "serial:" + c.Serial
	case fallback != "":
		c.Key = fallback
	default:
		c.Key = "names:" + strings.Join(c.DNSNames, ",") + "@" + c.NotBefore.UTC().Format(time.RFC3339)
	}
}

// Merge folds the issuances of several sources into one list, keyed by
// Cert.Key: the first occurrence wins, later ones contribute the fields it
// lacks (CAA domains, hashes, revocation, earliest log time, sources).
// Certificates whose key is not a serial number are merged with a
// serial-keyed one when issuer CN, names and notBefore agree. The result is
// sorted by notBefore, newest first.
func Merge(lists ...[]*Cert) []*Cert {
	byKey := map[string]*Cert{}
	var order []*Cert
	for _, l := range lists {
		for _, c := range l {
			if prev, ok := byKey[c.Key]; ok {
				prev.absorb(c)
				continue
			}
			cc := *c
			cc.Sources = append([]string(nil), c.Sources...)
			byKey[c.Key] = &cc
			order = append(order, &cc)
		}
	}
	// Second pass: certificates without a serial number (Cert Spotter
	// without cert_der) merged into a serial-keyed twin.
	var out []*Cert
	for _, c := range order {
		if c.Serial == "" {
			if twin := findTwin(order, c); twin != nil {
				twin.absorb(c)
				continue
			}
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].NotBefore.Equal(out[j].NotBefore) {
			return out[i].NotBefore.After(out[j].NotBefore)
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func findTwin(all []*Cert, c *Cert) *Cert {
	for _, o := range all {
		if o == c || o.Serial == "" {
			continue
		}
		if o.NotBefore.Equal(c.NotBefore) && strings.Join(o.DNSNames, ",") == strings.Join(c.DNSNames, ",") &&
			(c.IssuerCN == "" || strings.EqualFold(o.IssuerCN, c.IssuerCN)) {
			return o
		}
	}
	return nil
}

func (c *Cert) absorb(o *Cert) {
	for _, s := range o.Sources {
		if !contains(c.Sources, s) {
			c.Sources = append(c.Sources, s)
		}
	}
	if len(c.IssuerCAADomains) == 0 {
		c.IssuerCAADomains = o.IssuerCAADomains
	}
	if c.IssuerFriendly == "" {
		c.IssuerFriendly = o.IssuerFriendly
	}
	if c.IssuerOrg == "" {
		c.IssuerOrg = o.IssuerOrg
	}
	if c.IssuerCN == "" {
		c.IssuerCN = o.IssuerCN
	}
	if c.CertSHA256 == "" {
		c.CertSHA256 = o.CertSHA256
	}
	if c.SPKISHA256 == "" {
		c.SPKISHA256 = o.SPKISHA256
	}
	if len(c.IPAddresses) == 0 {
		c.IPAddresses = o.IPAddresses
	}
	if !o.LoggedAt.IsZero() && (c.LoggedAt.IsZero() || o.LoggedAt.Before(c.LoggedAt)) {
		c.LoggedAt = o.LoggedAt
	}
	c.Revoked = c.Revoked || o.Revoked
	// A precertificate and its certificate list the same names; union
	// them anyway in case a source truncated the list.
	c.DNSNames = normNames(append(append([]string(nil), c.DNSNames...), o.DNSNames...))
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
