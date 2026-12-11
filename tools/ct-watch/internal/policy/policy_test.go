package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/ct"
)

func TestMatchName(t *testing.T) {
	cases := []struct {
		pat, name string
		want      bool
	}{
		{"www.example.com", "www.example.com", true},
		{"www.example.com", "example.com", false},
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "*.example.com", true},
		{"*.example.com", "a.b.example.com", false},
		{"*.example.com", "example.com", false},
		{"*.example.com", "aexample.com", false},
		{"**.example.com", "a.b.example.com", true},
		{"**.example.com", "*.b.example.com", true},
		{"**.example.com", "example.com", false},
		{"**.example.com", "badexample.com", false},
	}
	for _, c := range cases {
		if got := MatchName(c.pat, c.name); got != c.want {
			t.Errorf("MatchName(%q, %q) = %v", c.pat, c.name, got)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "p.json")
	os.WriteFile(good, []byte(`{"domains":["Example.COM."],"allowed_issuers":["Let's Encrypt","caa:pki.goog"],
		"expected_names":["WWW.example.com","*.example.com"],"include_subdomains":false,"check_caa":false,
		"caa_identities":[{"match":"Corp CA","domains":["ca.corp.example"]}]}`), 0o644)
	p, err := Load(good)
	if err != nil {
		t.Fatal(err)
	}
	if p.Domains[0] != "example.com" || p.ExpectedNames[0] != "www.example.com" || p.Subdomains() || p.CAAEnabled() {
		t.Fatalf("%+v", p)
	}
	for name, content := range map[string]string{
		"typo":     `{"domain":["example.com"]}`,
		"baddom":   `{"domains":["*.example.com"]}`,
		"tld":      `{"domains":["com"]}`,
		"badpat":   `{"domains":["example.com"],"expected_names":["a.*.example.com"]}`,
		"emptyiss": `{"domains":["example.com"],"allowed_issuers":[" "]}`,
		"caaid":    `{"domains":["example.com"],"caa_identities":[{"match":"x"}]}`,
		"json":     `{`,
	} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(content), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Load(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
}

func TestIssuerAllowed(t *testing.T) {
	p := &Policy{AllowedIssuers: []string{"let's encrypt", "caa:pki.goog"}}
	le := &ct.Cert{IssuerOrg: "Let's Encrypt", IssuerCN: "R11"}
	if ok, m := p.IssuerAllowed(le, nil); !ok || m != "let's encrypt" {
		t.Fatal("LE by name")
	}
	gts := &ct.Cert{IssuerOrg: "Google Trust Services", IssuerCN: "WR1"}
	if ok, _ := p.IssuerAllowed(gts, []string{"pki.goog"}); !ok {
		t.Fatal("GTS by CAA identity")
	}
	if ok, _ := p.IssuerAllowed(gts, nil); ok {
		t.Fatal("GTS without CAA identity must not match")
	}
	evil := &ct.Cert{IssuerOrg: "Evil CA", Issuer: "CN=Evil"}
	if ok, _ := p.IssuerAllowed(evil, []string{"evil.example"}); ok {
		t.Fatal("evil allowed")
	}
	if !strings.Contains(p.AllowedIssuers[0], "encrypt") {
		t.Fatal()
	}
}
