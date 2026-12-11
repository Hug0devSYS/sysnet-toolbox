package deploy

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/ct"
)

var now = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

const tlsauditJSON = `[
 {"target":"www.example.com:443","name":"www.example.com","checked_at":"2026-12-11T00:00:00Z",
  "certificate":{"serial":"3A1B2C3D4","sha256_fingerprint":"AB:CD","dns_names":["www.example.com","example.com"],"not_before":"2026-12-01T09:00:00Z"}},
 {"target":"api.example.com:443","name":"api.example.com","server_name":"api.example.com",
  "certificate":{"serial":"99","sha256_fingerprint":"ff","dns_names":["*.example.com"],"not_before":"2026-12-05T00:00:00Z"}},
 {"target":"down.example.com:443","name":"down.example.com","error":"connection refused"},
 {"target":"192.0.2.10:443","name":"192.0.2.10"}
]`

func load(t *testing.T) *Inventory {
	p := filepath.Join(t.TempDir(), "t.json")
	os.WriteFile(p, []byte(tlsauditJSON), 0o644)
	inv, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func TestLoad(t *testing.T) {
	inv := load(t)
	if inv.Endpoints != 2 || len(inv.Served) != 2 || inv.Names["down.example.com"] || !inv.Names["api.example.com"] || inv.Names["192.0.2.10"] {
		t.Fatalf("%+v", inv)
	}
	if inv.Served[0].SHA256 != "abcd" {
		t.Fatal(inv.Served[0].SHA256)
	}
	dir := t.TempDir()
	for name, c := range map[string]string{"txt": "hello", "obj": `{"x":1}`, "arr": `[{"x":1}]`, "bad": `[`} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(c), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	single := filepath.Join(dir, "single")
	os.WriteFile(single, []byte(`{"target":"a.example.com:443","name":"a.example.com","certificate":{"serial":"1"}}`), 0o644)
	if inv, err := Load(single); err != nil || !inv.Names["a.example.com"] {
		t.Fatalf("single report: %v", err)
	}
}

func TestMatch(t *testing.T) {
	inv := load(t)
	day := 24 * time.Hour
	cases := []struct {
		name string
		c    ct.Cert
		want Status
	}{
		{"by serial", ct.Cert{Serial: "3A1B2C3D4", DNSNames: []string{"www.example.com"}}, Deployed},
		{"by fingerprint", ct.Cert{CertSHA256: "ff", DNSNames: []string{"x.example.com"}}, Deployed},
		{"renewed", ct.Cert{Serial: "1", DNSNames: []string{"example.com", "www.example.com"}, NotBefore: now.Add(-60 * day)}, Superseded},
		{"renewed wildcard covers api", ct.Cert{Serial: "2", DNSNames: []string{"api.example.com"}, NotBefore: now.Add(-30 * day)}, Superseded},
		{"recent", ct.Cert{Serial: "3", DNSNames: []string{"www.example.com"}, NotBefore: now.Add(-time.Hour)}, Recent},
		{"shadow", ct.Cert{Serial: "4", DNSNames: []string{"api.example.com"}, NotBefore: now.Add(-3 * day)}, NotDeployed},
		{"unreachable endpoint proves nothing", ct.Cert{Serial: "8", DNSNames: []string{"down.example.com"}, NotBefore: now.Add(-10 * day)}, OutOfScope},
		{"partly renewed", ct.Cert{Serial: "9", DNSNames: []string{"api.example.com", "www.example.com"}, NotBefore: now.Add(-8 * day)}, NotDeployed},
		{"newer than served", ct.Cert{Serial: "5", DNSNames: []string{"www.example.com"}, NotBefore: now.Add(-5 * day)}, NotDeployed},
		{"out of scope", ct.Cert{Serial: "6", DNSNames: []string{"vpn.example.com"}, NotBefore: now.Add(-10 * day)}, OutOfScope},
		{"wildcard audited", ct.Cert{Serial: "7", DNSNames: []string{"*.example.com"}, NotBefore: now.Add(-20 * day)}, Superseded},
	}
	for _, tc := range cases {
		c := tc.c
		if got := inv.Match(&c, now, 72*time.Hour); got.Status != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got.Status, tc.want)
		}
	}
}
