package caa

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/resolver"
)

func TestEvaluate(t *testing.T) {
	f := resolver.NewFake().
		CAA("example.com", 0, "issue", "letsencrypt.org").
		CAA("example.com", 0, "issue", "pki.goog; validationmethods=dns-01").
		CAA("example.com", 0, "issuewild", ";").
		CAA("example.com", 0, "iodef", "mailto:sec@example.com").
		Addr("www.example.com", "192.0.2.1").
		CAA("shop.example.com", 0, "issue", "digicert.com").
		CAA("strict.example.com", 128, "future-tag", "x").
		CAA("strict.example.com", 0, "issue", "letsencrypt.org").
		CAA("none.example.com", 0, "issue", ";").
		CAA("report.example.org", 0, "iodef", "mailto:x@example.org").
		CNAME("cdn.example.com", "edge.cdn.example.net").
		CAA("edge.cdn.example.net", 0, "issue", "amazon.com")
	c := &Checker{R: f}
	le := []string{"letsencrypt.org"}
	cases := []struct {
		name    string
		domains []string
		status  Status
		owner   string
		prop    string
	}{
		{"www.example.com", le, Authorised, "example.com", "issue"},
		{"deep.www.example.com", []string{"pki.goog"}, Authorised, "example.com", "issue"},
		{"www.example.com", []string{"digicert.com"}, NotAuthorised, "example.com", "issue"},
		{"*.example.com", le, NotAuthorised, "example.com", "issuewild"},
		{"shop.example.com", le, NotAuthorised, "shop.example.com", "issue"},
		{"*.shop.example.com", []string{"digicert.com"}, Authorised, "shop.example.com", "issue"},
		{"strict.example.com", le, NotAuthorised, "strict.example.com", ""},
		{"none.example.com", le, NotAuthorised, "none.example.com", "issue"},
		{"www.example.com", nil, UnknownCA, "example.com", "issue"},
		{"a.report.example.org", le, Unrestricted, "report.example.org", ""},
		{"nothing.example.net", le, Unrestricted, "", ""},
		// CAA follows the CNAME of the queried name (RFC 8659 section 3).
		{"cdn.example.com", []string{"amazon.com"}, Authorised, "cdn.example.com", "issue"},
	}
	for _, tc := range cases {
		res, err := c.Evaluate(context.Background(), tc.name, tc.domains)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if res.Status != tc.status || res.Owner != tc.owner || res.Property != tc.prop {
			t.Errorf("%s %v: got %+v, want %s at %q (%s)", tc.name, tc.domains, res, tc.status, tc.owner, tc.prop)
		}
		if res.Status == NotAuthorised && res.Reason == "" {
			t.Errorf("%s: no reason", tc.name)
		}
	}
	// Results are cached by the resolver, not here: the climb stops at the
	// first non-empty RRset.
	if f.Calls["example.com. CAA"] == 0 || f.Calls["com. CAA"] != 0 {
		t.Fatalf("climb did not stop at example.com: %v", f.Calls)
	}
}

func TestEvaluateError(t *testing.T) {
	f := resolver.NewFake().Fail("example.com", dnswire.TypeCAA, errors.New("SERVFAIL"))
	_, err := (&Checker{R: f}).Evaluate(context.Background(), "www.example.com", []string{"x"})
	if err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Fatalf("err = %v", err)
	}
}

func TestIssuerDomain(t *testing.T) {
	for in, want := range map[string]string{
		"letsencrypt.org": "letsencrypt.org", " LetsEncrypt.org. ; accounturi=x": "letsencrypt.org", ";": "", "": "",
	} {
		if got := IssuerDomain(in); got != want {
			t.Errorf("IssuerDomain(%q) = %q", in, got)
		}
	}
}

func TestIdentify(t *testing.T) {
	if got := Identify([]string{"PKI.goog."}, "x", "y", "", nil); strings.Join(got, ",") != "pki.goog" {
		t.Fatalf("source domains: %v", got)
	}
	if got := Identify(nil, "Let's Encrypt", "R11", "", nil); strings.Join(got, ",") != "letsencrypt.org" {
		t.Fatalf("LE: %v", got)
	}
	got := Identify(nil, "Cloudflare, Inc.", "Cloudflare Inc ECC CA-3", "", nil)
	if !contains(got, "digicert.com") {
		t.Fatalf("Cloudflare: %v", got)
	}
	if got := Identify(nil, "", "", "CN=Sectigo RSA Domain Validation Secure Server CA", nil); !contains(got, "sectigo.com") {
		t.Fatalf("DN fallback: %v", got)
	}
	extra := []IssuerRule{{Match: "Corp Issuing", Domains: []string{"ca.corp.example"}}}
	if got := Identify(nil, "Corp", "Corp Issuing CA 1", "", extra); strings.Join(got, ",") != "ca.corp.example" {
		t.Fatalf("extra: %v", got)
	}
	if got := Identify(nil, "Unknown Org", "Unknown", "", nil); len(got) != 0 {
		t.Fatalf("unknown: %v", got)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
