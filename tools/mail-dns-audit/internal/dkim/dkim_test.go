package dkim

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/resolver"
)

// rsaKey returns a base64 SubjectPublicKeyInfo for an RSA modulus of the
// given size (not a usable key: only the size matters here).
func rsaKey(t *testing.T, bits int, pkcs1 bool) string {
	t.Helper()
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Add(n, big.NewInt(1))
	pub := &rsa.PublicKey{N: n, E: 65537}
	if pkcs1 {
		return base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(pub))
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestParseKey(t *testing.T) {
	k2048 := rsaKey(t, 2048, false)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ed := base64.StdEncoding.EncodeToString(edPub)
	cases := []struct {
		rec     string
		typ     string
		bits    int
		revoked bool
		testing bool
		err     string
	}{
		{"v=DKIM1; k=rsa; p=" + k2048, "rsa", 2048, false, false, ""},
		{"p=" + k2048[:40] + " " + k2048[40:], "rsa", 2048, false, false, ""},
		{"v=DKIM1; p=" + rsaKey(t, 1024, true), "rsa", 1024, false, false, ""},
		{"v=DKIM1; k=ed25519; p=" + ed, "ed25519", 256, false, false, ""},
		{"v=DKIM1; t=y:s; p=" + k2048, "rsa", 2048, false, true, ""},
		{"v=DKIM1; p=", "rsa", 0, true, false, ""},
		{"v=DKIM2; p=" + k2048, "", 0, false, false, "unsupported version"},
		{"k=rsa; v=DKIM1; p=" + k2048, "", 0, false, false, "first tag"},
		{"v=DKIM1; k=rsa", "", 0, false, false, "missing p="},
		{"v=DKIM1; p=!!!", "", 0, false, false, "base64"},
		{"v=DKIM1; p=AAAA", "", 0, false, false, "not an RSA public key"},
		{"v=DKIM1; k=ed25519; p=" + k2048, "", 0, false, false, "ed25519 key is"},
		{"v=DKIM1; k=dsa; p=" + k2048, "", 0, false, false, "unknown key type"},
		{"v=DKIM1; h=sha1; p=" + k2048, "", 0, false, false, "rsa-sha1 is obsolete"},
		{"v=DKIM1; p=a; p=b", "", 0, false, false, "duplicate"},
	}
	for _, c := range cases {
		k, err := ParseKey(c.rec)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("ParseKey(%.40q) err = %v, want %q", c.rec, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseKey(%.40q): %v", c.rec, err)
			continue
		}
		if k.KeyType != c.typ || k.Bits != c.bits || k.Revoked != c.revoked || k.Testing != c.testing {
			t.Errorf("ParseKey(%.40q) = %+v", c.rec, k)
		}
	}
}

func dump(fs finding.List) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "\n  %s %s: %s", f.Severity, f.Subject, f.Message)
	}
	return b.String()
}

func has(fs finding.List, sev finding.Severity, sub string) bool {
	for _, f := range fs {
		if f.Severity == sev && strings.Contains(f.Subject+" "+f.Message, sub) {
			return true
		}
	}
	return false
}

func TestAudit(t *testing.T) {
	ctx := context.Background()
	f := resolver.NewFake().
		TXT("selector1._domainkey.example.com", "v=DKIM1; k=rsa; p="+rsaKey(t, 2048, false)).
		CNAME("selector2._domainkey.example.com", "selector2-example-com._domainkey.tenant.onmicrosoft.com").
		TXT("selector2-example-com._domainkey.tenant.onmicrosoft.com", "v=DKIM1; k=rsa; p="+rsaKey(t, 1024, false)).
		TXT("old._domainkey.example.com", "v=DKIM1; p=").
		TXT("tiny._domainkey.example.com", "v=DKIM1; p="+rsaKey(t, 768, false)).
		TXT("dup._domainkey.example.com", "v=DKIM1; p="+rsaKey(t, 2048, false)).
		TXT("dup._domainkey.example.com", "v=DKIM1; p="+rsaKey(t, 2048, false)).
		TXT("test._domainkey.example.com", "v=DKIM1; t=y; p="+rsaKey(t, 2048, false)).
		Fail("flaky._domainkey.example.com", dnswire.TypeTXT, errors.New("SERVFAIL"))
	r := Audit(ctx, f, "example.com", []string{"old", "tiny", "dup", "test", "missing", "flaky", "OLD"}, true)
	for _, w := range []struct {
		sev finding.Severity
		sub string
	}{
		{finding.Warning, "selector2._domainkey.example.com RSA key of 1024 bits"},
		{finding.Warning, "\"old\" is revoked"},
		{finding.Critical, "768 bits"},
		{finding.Critical, "2 key records"},
		{finding.Warning, "t=y"},
		{finding.Critical, "\"missing\" has no DKIM key"},
		{finding.Unknown, "flaky._domainkey.example.com lookup failed"},
	} {
		if !has(r.Findings, w.sev, w.sub) {
			t.Errorf("missing %s %q:%s", w.sev, w.sub, dump(r.Findings))
		}
	}
	var s2 *Key
	for _, k := range r.Keys {
		if k.Selector == "selector2" {
			s2 = k
		}
	}
	if s2 == nil || s2.CNAME != "selector2-example-com._domainkey.tenant.onmicrosoft.com" || s2.Bits != 1024 {
		t.Errorf("selector2 = %+v", s2)
	}
	if want := 6 + len(CommonSelectors); r.Probed != want {
		t.Errorf("probed %d selectors, want %d (explicit ones deduplicated)", r.Probed, want)
	}
	if has(r.Findings, finding.Critical, "\"google\"") {
		t.Error("a missing probed selector was reported")
	}
}

func TestAuditNothingFound(t *testing.T) {
	ctx := context.Background()
	f := resolver.NewFake().TXT("example.com", "v=spf1 -all")
	r := Audit(ctx, f, "example.com", nil, true)
	if !has(r.Findings, finding.Info, "_domainkey.example.com does not exist") || r.Probed != 0 {
		t.Fatalf("probed=%d:%s", r.Probed, dump(r.Findings))
	}
	// _domainkey exists (as an empty non-terminal) but no common selector.
	f.TXT("custom2024._domainkey.example.com", "v=DKIM1; p="+rsaKey(t, 2048, false))
	r = Audit(ctx, f, "example.com", nil, true)
	if !has(r.Findings, finding.Info, "no DKIM key found among") || r.Probed != len(CommonSelectors) {
		t.Fatalf("probed=%d:%s", r.Probed, dump(r.Findings))
	}
	r = Audit(ctx, f, "example.com", []string{"custom2024"}, false)
	if finding.Status(r.Findings) != finding.OK || len(r.Keys) != 1 || r.Probed != 1 {
		t.Fatalf("keys=%v:%s", r.Keys, dump(r.Findings))
	}
}
