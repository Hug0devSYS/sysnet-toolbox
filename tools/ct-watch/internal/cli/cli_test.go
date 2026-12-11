package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/resolver"
)

var now = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

type entry struct {
	id                int64
	issuer, names     string
	notBefore, notAft time.Time
	serial            string
}

func crtsh(es []entry) string {
	var parts []string
	for _, e := range es {
		parts = append(parts, fmt.Sprintf(`{"issuer_ca_id":1,"issuer_name":%q,"common_name":"","name_value":%q,"id":%d,"entry_timestamp":%q,"not_before":%q,"not_after":%q,"serial_number":%q}`,
			e.issuer, strings.ReplaceAll(e.names, ",", "\n"), e.id, e.notBefore.Format("2006-01-02T15:04:05"),
			e.notBefore.Format("2006-01-02T15:04:05"), e.notAft.Format("2006-01-02T15:04:05"), e.serial))
	}
	return "[" + strings.Join(parts, ",") + "]"
}

const (
	le     = "C=US, O=Let's Encrypt, CN=R11"
	evil   = "C=XX, O=Totally Legit CA, CN=TL Issuing"
	sectig = "C=GB, O=Sectigo Limited, CN=Sectigo RSA Domain Validation Secure Server CA"
)

var day = 24 * time.Hour

func baseEntries() []entry {
	return []entry{
		{1, le, "example.com,www.example.com", now.Add(-10 * day), now.Add(80 * day), "0a"},
		{2, evil, "login.example.com", now.Add(-2 * day), now.Add(88 * day), "0e"},
		{3, sectig, "shop.example.com", now.Add(-20 * day), now.Add(70 * day), "05"},
		{4, le, "api.example.com", now.Add(-180 * day), now.Add(185 * day), "07"},
		{5, le, "dev.internal.example.com,partner.example.net", now.Add(-5 * day), now.Add(85 * day), "08"},
		{6, le, "old.example.com", now.Add(-200 * day), now.Add(-110 * day), "09"},
	}
}

type fakeCT struct {
	mu      sync.Mutex
	entries []entry
	fail    bool
}

func (f *fakeCT) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.URL.Query().Get("q") == "example.com" {
		fmt.Fprint(w, "[]")
		return
	}
	fmt.Fprint(w, crtsh(f.entries))
}

func setup(t *testing.T) (*fakeCT, *httptest.Server, *Deps, string) {
	f := &fakeCT{entries: baseEntries()}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	res := resolver.NewFake().CAA("example.com", 0, "issue", "letsencrypt.org")
	deps := &Deps{Resolver: res, Now: func() time.Time { return now }, Getenv: func(string) string { return "" }}
	dir := t.TempDir()
	tls := `[{"target":"www.example.com:443","name":"www.example.com","certificate":{"serial":"A","dns_names":["example.com","www.example.com"],"not_before":"2026-12-01T12:00:00Z"}},
	        {"target":"shop.example.com:443","name":"shop.example.com","certificate":{"serial":"5","dns_names":["shop.example.com"],"not_before":"2026-11-21T12:00:00Z"}},
	        {"target":"login.example.com:443","name":"login.example.com","certificate":{"serial":"1234","dns_names":["login.example.com"],"not_before":"2026-10-01T00:00:00Z"}}]`
	os.WriteFile(filepath.Join(dir, "tls.json"), []byte(tls), 0o644)
	pol := `{"domains":["example.com"],"allowed_issuers":["Let's Encrypt","Sectigo"],
	  "expected_names":["example.com","www.example.com","login.example.com","shop.example.com","api.example.com"]}`
	os.WriteFile(filepath.Join(dir, "policy.json"), []byte(pol), 0o644)
	return f, srv, deps, dir
}

type jsonReport struct {
	Status   string `json:"status"`
	Baseline bool   `json:"baseline"`
	Findings []struct {
		Check, Severity, Subject, Message string
	} `json:"findings"`
	Certificates []struct {
		Key      string   `json:"key"`
		New      bool     `json:"new"`
		Watched  []string `json:"watched_names"`
		Status   string   `json:"status"`
		Findings []struct {
			Check, Severity, Message string
		} `json:"findings"`
		Deployment *struct{ Status string } `json:"deployment"`
	} `json:"certificates"`
	Summary struct{ Certificates, New, Critical, Warning int }
}

func run(t *testing.T, deps *Deps, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(context.Background(), args, &out, &errb, deps)
	return code, out.String(), errb.String()
}

func decode(t *testing.T, s string) jsonReport {
	t.Helper()
	var r jsonReport
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		t.Fatalf("bad JSON: %v\n%s", err, s)
	}
	return r
}

func checksOf(r jsonReport, key string) map[string]string {
	m := map[string]string{}
	for _, c := range r.Certificates {
		if c.Key == key {
			for _, f := range c.Findings {
				m[f.Check] = f.Severity
			}
			if c.Deployment != nil {
				m["deploy:"+c.Deployment.Status] = "x"
			}
		}
	}
	return m
}

func TestFullAudit(t *testing.T) {
	_, srv, deps, dir := setup(t)
	code, out, stderr := run(t, deps, "--json", "--crtsh-url", srv.URL+"/", "--policy", filepath.Join(dir, "policy.json"),
		"--tlsaudit", filepath.Join(dir, "tls.json"), "--deploy-grace", "1d")
	if code != ExitCritical {
		t.Fatalf("exit %d, stderr %s\n%s", code, stderr, out)
	}
	r := decode(t, out)
	if r.Status != "critical" || r.Summary.Certificates != 5 {
		t.Fatalf("status %s, %d certificates (expired one must be dropped)", r.Status, r.Summary.Certificates)
	}
	want := map[string][]string{
		"serial:A": {"deploy:deployed"},
		"serial:E": {"unexpected-issuer", "deploy:not-deployed", "not-deployed"},
		"serial:5": {"caa", "deploy:deployed"},
		"serial:7": {"validity"},
		"serial:8": {"unexpected-name", "foreign-names"},
	}
	for key, checks := range want {
		got := checksOf(r, key)
		for _, c := range checks {
			if _, ok := got[c]; !ok {
				t.Errorf("%s: missing %s (got %v)", key, c, got)
			}
		}
	}
	if got := checksOf(r, "serial:A"); len(got) != 1 {
		t.Errorf("deployed LE certificate must be clean: %v", got)
	}
	if checksOf(r, "serial:E")["unexpected-issuer"] != "critical" || checksOf(r, "serial:5")["caa"] != "warning" {
		t.Error("severities")
	}
	var unknownCA bool
	for _, f := range r.Findings {
		if f.Check == "caa-unknown-ca" && strings.Contains(f.Subject, "Totally Legit") {
			unknownCA = true
		}
	}
	if !unknownCA {
		t.Errorf("unknown CA not reported: %+v", r.Findings)
	}

	// Text output carries the same verdicts, sanitised.
	code, out, _ = run(t, deps, "--crtsh-url", srv.URL+"/", "--policy", filepath.Join(dir, "policy.json"))
	if code != ExitCritical || !strings.Contains(out, "unexpected-issuer") || !strings.Contains(out, "Summary:") {
		t.Fatalf("text output:\n%s", out)
	}
}

func TestNoCAADomain(t *testing.T) {
	_, srv, deps, _ := setup(t)
	deps.Resolver = resolver.NewFake()
	code, out, _ := run(t, deps, "--json", "--crtsh-url", srv.URL+"/", "example.com")
	r := decode(t, out)
	var msg string
	for _, f := range r.Findings {
		if f.Check == "no-caa" {
			msg = f.Message
		}
	}
	if !strings.Contains(msg, `example.com. CAA 0 issue "letsencrypt.org"`) || !strings.Contains(msg, `"sectigo.com"`) {
		t.Fatalf("no-caa suggestion: %q", msg)
	}
	// Without allow-list or inventory only the validity warning remains.
	if code != ExitWarning {
		t.Fatalf("exit %d", code)
	}
}

func TestStateAndOnlyNew(t *testing.T) {
	f, srv, deps, dir := setup(t)
	statePath := filepath.Join(dir, "state.json")
	base := []string{"--json", "--crtsh-url", srv.URL + "/", "--no-caa", "--state", statePath, "--only-new", "--new-severity", "warning"}
	argv := func(extra ...string) []string {
		a := append(append([]string(nil), base...), extra...)
		return append(a, "example.com")
	}
	args := argv()
	code, out, stderr := run(t, deps, args...)
	if out == "" {
		t.Fatalf("no output: %s", stderr)
	}
	r := decode(t, out)
	if code != ExitOK || !r.Baseline || r.Summary.Certificates != 0 {
		t.Fatalf("baseline run: exit %d %+v", code, r)
	}
	f.mu.Lock()
	f.entries = append(f.entries, entry{7, evil, "pay.example.com", now.Add(-time.Hour), now.Add(90 * day), "0f"})
	f.mu.Unlock()
	code, out, _ = run(t, deps, argv("--issuer", "Let's Encrypt")...)
	r = decode(t, out)
	if code != ExitCritical || r.Summary.Certificates != 1 || r.Summary.New != 1 || r.Certificates[0].Key != "serial:F" {
		t.Fatalf("second run: exit %d %+v", code, r)
	}
	if got := checksOf(r, "serial:F"); got["new-certificate"] != "warning" || got["unexpected-issuer"] != "critical" {
		t.Fatalf("new cert findings: %v", got)
	}
	code, out, _ = run(t, deps, args...)
	if r = decode(t, out); code != ExitOK || r.Summary.Certificates != 0 {
		t.Fatalf("third run must be quiet: exit %d %+v", code, r)
	}

	// Adding a domain later: its certificates are a baseline, not "new".
	f.mu.Lock()
	f.entries = append(f.entries, entry{8, le, "www.example.org", now.Add(-time.Hour), now.Add(90 * day), "10"})
	f.mu.Unlock()
	code, out, _ = run(t, deps, append(argv(), "example.org")...)
	if r = decode(t, out); r.Summary.New != 0 {
		t.Fatalf("new domain must be baselined: exit %d %+v", code, r)
	}

	// A failing source leaves the state untouched and exits UNKNOWN.
	before, _ := os.ReadFile(statePath)
	f.mu.Lock()
	f.fail = true
	f.mu.Unlock()
	code, out, _ = run(t, deps, argv("--retries", "0")...)
	after, _ := os.ReadFile(statePath)
	if code != ExitUnknown || !bytes.Equal(before, after) {
		t.Fatalf("failing source: exit %d, state changed: %v\n%s", code, !bytes.Equal(before, after), out)
	}
}

func TestOfflineSaveInput(t *testing.T) {
	_, srv, deps, dir := setup(t)
	saved := filepath.Join(dir, "saved.json")
	if code, _, stderr := run(t, deps, "--crtsh-url", srv.URL+"/", "--no-caa", "--save", saved, "example.com"); code == ExitUnknown {
		t.Fatalf("save run: %s", stderr)
	}
	code, out, stderr := run(t, deps, "--json", "--source", "none", "--input", saved, "--no-caa", "--issuer", "Let's Encrypt", "--since", "7d", "example.com")
	if code != ExitCritical {
		t.Fatalf("offline: exit %d %s", code, stderr)
	}
	r := decode(t, out)
	// --since 7d keeps the evil (2 days) and the dev (5 days) certificates.
	if r.Summary.Certificates != 2 {
		t.Fatalf("--since: %d certificates", r.Summary.Certificates)
	}
	// Exact-name scope.
	code, out, _ = run(t, deps, "--json", "--source", "none", "--input", saved, "--no-caa", "--no-subdomains", "example.com")
	if r = decode(t, out); code != ExitOK || r.Summary.Certificates != 1 {
		t.Fatalf("--no-subdomains: exit %d, %d certificates", code, r.Summary.Certificates)
	}
	// --ignore removes delegated names from the watch.
	code, out, _ = run(t, deps, "--json", "--source", "none", "--input", saved, "--no-caa", "--ignore", "**.internal.example.com", "--ignore", "api.example.com", "example.com")
	if r = decode(t, out); code != ExitOK || r.Summary.Certificates != 3 {
		t.Fatalf("--ignore: exit %d, %d certificates", code, r.Summary.Certificates)
	}
}

func TestCertSpotterSource(t *testing.T) {
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if r.URL.Query().Get("after") != "" {
			fmt.Fprint(w, "[]")
			return
		}
		fmt.Fprint(w, `[{"id":"9","tbs_sha256":"aa","dns_names":["www.example.com"],"not_before":"2026-12-10T00:00:00Z","not_after":"2027-03-10T00:00:00Z",
		  "issuer":{"friendly_name":"Google Trust Services","name":"C=US, O=Google Trust Services, CN=WR1","caa_domains":["pki.goog"]}}]`)
	}))
	defer srv.Close()
	_, _, deps, dir := setup(t)
	tok := filepath.Join(dir, "token")
	os.WriteFile(tok, []byte("key123\n"), 0o600)
	code, out, stderr := run(t, deps, "--json", "--source", "certspotter", "--certspotter-url", srv.URL, "--certspotter-token-file", tok, "--issuer", "caa:pki.goog", "example.com")
	r := decode(t, out)
	if auth != "Bearer key123" {
		t.Fatalf("auth %q", auth)
	}
	// CAA at example.com allows only Let's Encrypt: warning, issuer allowed by CAA identity.
	if code != ExitWarning || checksOf(r, "tbs:aa")["caa"] != "warning" || checksOf(r, "tbs:aa")["unexpected-issuer"] != "" {
		t.Fatalf("exit %d %s %+v", code, stderr, r)
	}
}

func TestUsageErrors(t *testing.T) {
	_, _, deps, dir := setup(t)
	for _, args := range [][]string{
		{},
		{"--only-new", "example.com"},
		{"--source", "bogus", "example.com"},
		{"--source", "none", "example.com"},
		{"--new-severity", "loud", "example.com"},
		{"--since", "soon", "example.com"},
		{"--deploy-grace", "-1h", "example.com"},
		{"--policy", filepath.Join(dir, "missing.json")},
		{"--tlsaudit", filepath.Join(dir, "policy.json"), "example.com"},
		{"--name", "a.*.example.com", "example.com"},
		{"*.example.com"},
		{"--retries", "50", "example.com"},
		{"--bogus-flag"},
	} {
		if code, _, _ := run(t, deps, args...); code != ExitUnknown {
			t.Errorf("%v: exit %d, want 3", args, code)
		}
	}
	if code, out, _ := run(t, deps, "--version"); code != ExitOK || !strings.HasPrefix(out, "ct-watch ") {
		t.Fatalf("--version: %d %q", code, out)
	}
	if code, _, errOut := run(t, deps, "--help"); code != ExitOK || !strings.Contains(errOut, "Exit codes") {
		t.Fatalf("--help: %d", code)
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"3d": 72 * time.Hour, "1.5d": 36 * time.Hour, "90m": 90 * time.Minute} {
		if got, err := parseDuration(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "d", "-2d", "1w", "-5m"} {
		if _, err := parseDuration(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCleanControlChars(t *testing.T) {
	if got := clean("evil\x1b[31m.example.com\n"); strings.ContainsAny(got, "\x1b\n") {
		t.Fatalf("%q", got)
	}
}
