package ct

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/testpki"
)

var now = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func nowFn() time.Time { return now }

func noSleep(context.Context, time.Duration) error { return nil }

func TestNormSerial(t *testing.T) {
	for in, want := range map[string]string{
		"0a:1B:ff": "A1BFF", "00ab": "AB", "0xFF": "FF", "  03 ": "3", "": "", "zz": "", "0a-1b": "A1B", "g1": "",
	} {
		if got := NormSerial(in); got != want {
			t.Errorf("NormSerial(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormName(t *testing.T) {
	for in, want := range map[string]string{
		"WWW.Example.COM.": "www.example.com", "*.example.com": "*.example.com",
		"user@example.com": "", "a..b": "", "http://x": "", "": "",
		strings.Repeat("a", 64) + ".com": "",
	} {
		if got := NormName(in); got != want {
			t.Errorf("NormName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDNParts(t *testing.T) {
	cases := []struct{ dn, org, cn string }{
		{"C=US, O=Let's Encrypt, CN=R3", "Let's Encrypt", "R3"},
		{"CN=R11,O=Let's Encrypt,C=US", "Let's Encrypt", "R11"},
		{`C=US, O="DigiCert, Inc.", CN=DigiCert TLS RSA SHA256 2020 CA1`, "DigiCert, Inc.", "DigiCert TLS RSA SHA256 2020 CA1"},
		{`CN=Example\, Corp CA,O=Example\, Corp`, "Example, Corp", "Example, Corp CA"},
		{"garbage", "", ""},
	}
	for _, c := range cases {
		o, cn := dnParts(c.dn)
		if o != c.org || cn != c.cn {
			t.Errorf("dnParts(%q) = %q, %q; want %q, %q", c.dn, o, cn, c.org, c.cn)
		}
	}
}

const crtshFixture = `[
 {"issuer_ca_id":295815,"issuer_name":"C=US, O=Let's Encrypt, CN=R11","common_name":"www.example.com",
  "name_value":"example.com\nwww.example.com","id":15000000001,"entry_timestamp":"2026-12-01T10:00:01.234",
  "not_before":"2026-12-01T09:00:00","not_after":"2027-03-01T09:00:00","serial_number":"03a1b2c3d4"},
 {"issuer_ca_id":295815,"issuer_name":"C=US, O=Let's Encrypt, CN=R11","common_name":"www.example.com",
  "name_value":"example.com\nwww.example.com","id":15000000000,"entry_timestamp":"2026-12-01T09:59:59.000",
  "not_before":"2026-12-01T09:00:00","not_after":"2027-03-01T09:00:00","serial_number":"03a1b2c3d4"},
 {"issuer_ca_id":1,"issuer_name":"C=US, O=Old CA, CN=Old","common_name":"old.example.com",
  "name_value":"old.example.com","id":1,"entry_timestamp":"2025-01-01T00:00:00",
  "not_before":"2025-01-01T00:00:00","not_after":"2025-04-01T00:00:00","serial_number":"01"},
 {"issuer_ca_id":2,"issuer_name":"C=US, O=Other CA, CN=X","common_name":"notexample.com",
  "name_value":"notexample.com\nsmime@example.com","id":2,"entry_timestamp":"2026-11-01T00:00:00",
  "not_before":"2026-11-01T00:00:00","not_after":"2027-01-01T00:00:00","serial_number":"02"}
]`

func TestParseCrtShAndMerge(t *testing.T) {
	certs, err := ParseCrtSh([]byte(crtshFixture), "crtsh")
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 4 {
		t.Fatalf("got %d certs", len(certs))
	}
	m := Merge(certs)
	if len(m) != 3 {
		t.Fatalf("merge: got %d, want 3 (precert + cert folded)", len(m))
	}
	c := m[0]
	if c.Key != "serial:3A1B2C3D4" || c.IssuerOrg != "Let's Encrypt" || c.IssuerCN != "R11" {
		t.Fatalf("unexpected first cert: %+v", c)
	}
	if strings.Join(c.DNSNames, ",") != "example.com,www.example.com" || len(c.Sources) != 2 {
		t.Fatalf("names/sources: %v %v", c.DNSNames, c.Sources)
	}
	if !c.LoggedAt.Equal(time.Date(2026, 12, 1, 9, 59, 59, 0, time.UTC)) {
		t.Fatalf("earliest log time not kept: %v", c.LoggedAt)
	}
	// The e-mail address is not a DNS name.
	for _, x := range m {
		for _, n := range x.DNSNames {
			if strings.Contains(n, "@") {
				t.Fatalf("e-mail kept as DNS name: %v", x.DNSNames)
			}
		}
	}
	if _, err := ParseCrtSh([]byte(`[{"id":1,"not_before":"bad"}]`), "crtsh"); err == nil {
		t.Fatal("bad timestamp accepted")
	}
	if got, err := ParseCrtSh([]byte("  "), "crtsh"); err != nil || got != nil {
		t.Fatalf("empty body: %v %v", got, err)
	}
}

func TestCrtShFetch(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		queries = append(queries, q.Get("q"))
		if q.Get("output") != "json" || q.Get("exclude") != "expired" || q.Get("deduplicate") != "Y" {
			t.Errorf("missing parameters: %v", r.URL)
		}
		if !strings.HasPrefix(r.Header.Get("User-Agent"), "ct-watch/") {
			t.Errorf("user agent %q", r.Header.Get("User-Agent"))
		}
		if q.Get("q") == "example.com" {
			fmt.Fprint(w, "[]")
			return
		}
		fmt.Fprint(w, crtshFixture)
	}))
	defer srv.Close()
	s := &CrtSh{HTTP: &HTTP{UserAgent: "ct-watch/test", sleep: noSleep}, BaseURL: srv.URL + "/", Now: nowFn}
	certs, err := s.Fetch(context.Background(), "example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(queries, "|") != "example.com|%.example.com" {
		t.Fatalf("queries %v", queries)
	}
	// Expired and out-of-scope (notexample.com) certificates are dropped.
	if len(certs) != 1 || certs[0].Serial != "3A1B2C3D4" {
		t.Fatalf("got %+v", certs)
	}
	queries = nil
	if _, err := s.Fetch(context.Background(), "example.com", false); err != nil || len(queries) != 1 {
		t.Fatalf("exact-name fetch: %v %v", queries, err)
	}
}

func TestHTTPRetries(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			w.WriteHeader(http.StatusBadGateway)
		default:
			fmt.Fprint(w, "[]")
		}
	}))
	defer srv.Close()
	var waits []time.Duration
	h := &HTTP{Retries: 2, Backoff: time.Second, sleep: func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}}
	if _, _, err := h.get(context.Background(), srv.URL, nil); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 2 || waits[0] != 7*time.Second || waits[1] != 2*time.Second {
		t.Fatalf("waits %v (Retry-After then exponential backoff)", waits)
	}

	// 4xx other than 429: no retry; error body surfaced.
	calls.Store(0)
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"code":"invalid_domain","message":"bad domain"}`)
	}))
	defer srv2.Close()
	_, _, err := h.get(context.Background(), srv2.URL, nil)
	if !errors.Is(err, ErrStatus) || !strings.Contains(err.Error(), "invalid_domain") || calls.Load() != 1 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}

	// Size limit: not retried.
	calls.Store(0)
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, strings.Repeat("x", 100))
	}))
	defer srv3.Close()
	h.MaxBytes = 10
	if _, _, err := h.get(context.Background(), srv3.URL, nil); err == nil || calls.Load() != 1 {
		t.Fatalf("size limit: err=%v calls=%d", err, calls.Load())
	}

	// Per-request timeout.
	block := make(chan struct{})
	srv4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer srv4.Close()
	defer close(block)
	h = &HTTP{Timeout: 50 * time.Millisecond, Retries: 0}
	if _, _, err := h.get(context.Background(), srv4.URL, nil); err == nil {
		t.Fatal("timeout not enforced")
	}
}

func csPage(t *testing.T, items ...map[string]any) []byte {
	b, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCertSpotterFetch(t *testing.T) {
	ca := testpki.NewCA("Let's Encrypt", "R11")
	pre := ca.Issue(testpki.Leaf{Serial: 0x3a1b2c3d4, Names: []string{"www.example.com", "example.com"}, NotBefore: now.Add(-10 * 24 * time.Hour), NotAfter: now.Add(80 * 24 * time.Hour), Precert: true})
	other := ca.Issue(testpki.Leaf{Serial: 0x77, Names: []string{"api.example.com"}, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(89 * 24 * time.Hour)})
	pages := [][]byte{
		csPage(t, map[string]any{
			"id": "100", "tbs_sha256": "AA", "cert_sha256": "BB", "dns_names": []string{"example.com", "www.example.com"},
			"not_before": now.Add(-10 * 24 * time.Hour), "not_after": now.Add(80 * 24 * time.Hour), "revoked": false,
			"cert_der": base64.StdEncoding.EncodeToString(pre),
			"issuer":   map[string]any{"friendly_name": "Let's Encrypt", "name": "C=US, O=Let's Encrypt, CN=R11", "caa_domains": []string{"letsencrypt.org"}},
		}),
		csPage(t, map[string]any{
			"id": "101", "tbs_sha256": "CC", "dns_names": []string{"api.example.com"},
			"not_before": now.Add(-24 * time.Hour), "not_after": now.Add(89 * 24 * time.Hour), "revoked": false,
			"cert_der":   base64.StdEncoding.EncodeToString(other),
			"revocation": map[string]any{"time": "2026-12-10T00:00:00Z"},
		}, map[string]any{
			"id": "102", "tbs_sha256": "DD", "dns_names": []string{"nocert.example.com"},
			"not_before": now.Add(-24 * time.Hour), "not_after": now.Add(89 * 24 * time.Hour), "revoked": false,
			"issuer": map[string]any{"friendly_name": "Example CA", "name": "CN=Example Issuing,O=Example"},
		}),
		[]byte("[]"),
	}
	var afters []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			t.Errorf("auth header %q", r.Header.Get("Authorization"))
		}
		if q.Get("include_subdomains") != "true" || len(q["expand"]) < 5 {
			t.Errorf("params %v", q)
		}
		afters = append(afters, q.Get("after"))
		w.Write(pages[len(afters)-1])
	}))
	defer srv.Close()
	s := &CertSpotter{HTTP: &HTTP{sleep: noSleep}, BaseURL: srv.URL, Token: "s3cret", Now: nowFn}
	certs, err := s.Fetch(context.Background(), "example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(afters, ",") != ",100,102" {
		t.Fatalf("pagination: %v", afters)
	}
	if len(certs) != 3 {
		t.Fatalf("got %d certs", len(certs))
	}
	byName := map[string]*Cert{}
	for _, c := range certs {
		byName[c.DNSNames[0]] = c
	}
	le := byName["example.com"]
	if le.Serial != "3A1B2C3D4" || le.CertSHA256 != "bb" || strings.Join(le.IssuerCAADomains, ",") != "letsencrypt.org" || le.IssuerFriendly != "Let's Encrypt" {
		t.Fatalf("precert issuance: %+v", le)
	}
	if !byName["api.example.com"].Revoked {
		t.Fatal("revocation not reported")
	}
	nc := byName["nocert.example.com"]
	if nc.Key != "tbs:dd" || nc.IssuerOrg != "Example" || nc.IssuerCN != "Example Issuing" {
		t.Fatalf("issuance without cert_der: %+v", nc)
	}

	// The same issuance from crt.sh (serial known) and Cert Spotter merge.
	crt, _ := ParseCrtSh([]byte(crtshFixture), "crtsh")
	m := Merge(crt[:2], certs)
	found := 0
	for _, c := range m {
		if c.Serial == "3A1B2C3D4" {
			found++
			if len(c.Sources) != 3 || len(c.IssuerCAADomains) != 1 || c.CertSHA256 != "bb" {
				t.Fatalf("merged: %+v", c)
			}
		}
	}
	if found != 1 {
		t.Fatalf("issuance not merged across sources (%d)", found)
	}
}

func TestCertSpotterStuckPagination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `[{"id":"5","dns_names":["a.example.com"],"not_before":"2026-12-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}]`)
	}))
	defer srv.Close()
	s := &CertSpotter{HTTP: &HTTP{sleep: noSleep}, BaseURL: srv.URL, Now: nowFn}
	if _, err := s.Fetch(context.Background(), "example.com", true); err == nil || !strings.Contains(err.Error(), "did not advance") {
		t.Fatalf("err = %v", err)
	}
	s.MaxPages = 1
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `[{"id":"%d","dns_names":["a.example.com"],"not_before":"2026-12-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}]`, time.Now().UnixNano())
	})
	if _, err := s.Fetch(context.Background(), "example.com", true); err == nil || !strings.Contains(err.Error(), "pages") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadFileFormats(t *testing.T) {
	dir := t.TempDir()
	ca := testpki.NewCA("Example", "Example CA")
	leaf := ca.Issue(testpki.Leaf{Serial: 0xabc, Names: []string{"a.example.com"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)})
	pre := ca.Issue(testpki.Leaf{Serial: 0xabd, Names: []string{"b.example.com"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), Precert: true})
	pemPath := filepath.Join(dir, "certs.pem")
	os.WriteFile(pemPath, testpki.PEM(ca.Cert.Raw, leaf, pre), 0o644)
	certs, err := LoadFile(pemPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 {
		t.Fatalf("CA certificate must be skipped: got %d", len(certs))
	}
	if certs[0].CertSHA256 == "" || certs[1].CertSHA256 != "" {
		t.Fatal("precertificate must not get a certificate fingerprint")
	}
	if certs[0].IssuerOrg != "Example" || certs[0].SPKISHA256 == "" {
		t.Fatalf("issuer: %+v", certs[0])
	}
	x, _ := x509.ParseCertificate(pre)
	if !IsPrecert(x) {
		t.Fatal("IsPrecert")
	}

	savePath := filepath.Join(dir, "saved.json")
	if err := Save(savePath, []string{"example.com"}, certs, now); err != nil {
		t.Fatal(err)
	}
	back, err := LoadFile(savePath)
	if err != nil || len(back) != 2 || back[0].Key != certs[0].Key {
		t.Fatalf("save round trip: %v %v", back, err)
	}

	crtPath := filepath.Join(dir, "crt.json")
	os.WriteFile(crtPath, []byte(crtshFixture), 0o644)
	if c, err := LoadFile(crtPath); err != nil || len(c) != 4 {
		t.Fatalf("crt.sh file: %d %v", len(c), err)
	}
	csPath := filepath.Join(dir, "cs.json")
	os.WriteFile(csPath, []byte(`[{"id":"1","tbs_sha256":"ab","dns_names":["x.example.com"],"not_before":"2026-12-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}]`), 0o644)
	if c, err := LoadFile(csPath); err != nil || len(c) != 1 {
		t.Fatalf("certspotter file: %v %v", c, err)
	}

	for name, content := range map[string]string{
		"empty": "", "obj": `{"a":1}`, "arr": `[{"a":1}]`, "txt": "hello", "future": `{"ct_watch_certs":99}`,
		"nokey": `{"ct_watch_certs":1,"certs":[{"dns_names":["a.example.com"]}]}`, "pemca": string(testpki.PEM(ca.Cert.Raw)),
	} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(content), 0o644)
		if _, err := LoadFile(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := LoadFile(dir); err == nil {
		t.Error("directory accepted")
	}
}

func TestInScope(t *testing.T) {
	cases := []struct {
		name, dom string
		sub, want bool
	}{
		{"example.com", "example.com", false, true},
		{"www.example.com", "example.com", false, false},
		{"www.example.com", "example.com", true, true},
		{"*.example.com", "example.com", false, true},
		{"notexample.com", "example.com", true, false},
		{"a.b.example.com", "example.com", true, true},
	}
	for _, c := range cases {
		if got := InScope(c.name, c.dom, c.sub); got != c.want {
			t.Errorf("InScope(%q,%q,%v)=%v", c.name, c.dom, c.sub, got)
		}
	}
}

func TestValidityInclusive(t *testing.T) {
	c := &Cert{NotBefore: now, NotAfter: now.Add(90*24*time.Hour - time.Second)}
	if c.Validity() != 90*24*time.Hour {
		t.Fatal(c.Validity())
	}
}
