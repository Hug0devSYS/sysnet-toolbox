package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dane"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/mtasts"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/resolver"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/smtptest"
)

// wire serves a resolver.Fake as a recursive resolver at the DNS message
// level, so the CLI tests also exercise the stub resolver.
type wire struct{ f *resolver.Fake }

func (w wire) Exchange(ctx context.Context, _ netip.AddrPort, q *dnswire.Msg) (*dnswire.Msg, time.Duration, error) {
	qq := q.Question[0]
	resp := &dnswire.Msg{Header: dnswire.Header{ID: q.ID, Response: true, RecursionDesired: true, RecursionAvailable: true}, Question: q.Question}
	a, err := w.f.Lookup(ctx, qq.Name, qq.Type)
	if err != nil {
		resp.Rcode = dnswire.RcodeServFail
		return resp, 0, nil
	}
	cur := dnswire.CanonicalName(qq.Name)
	for _, c := range a.CNAMEs {
		resp.Answer = append(resp.Answer, dnswire.RR{Name: cur, Type: dnswire.TypeCNAME, TTL: 60, Data: &dnswire.CNAME{Target: c}})
		cur = c
	}
	resp.Answer = append(resp.Answer, a.RRs...)
	resp.Rcode = a.Rcode
	resp.AuthenticData = a.Secure
	// Round-trip through the wire format to catch packing bugs.
	b, err := resp.Pack()
	if err != nil {
		return nil, 0, err
	}
	m, err := dnswire.Unpack(b)
	return m, 0, err
}

type fetcher struct{ body string }

func (f fetcher) Fetch(_ context.Context, d string) (*mtasts.Fetched, error) {
	if f.body == "" {
		return nil, errors.New("no such host")
	}
	return &mtasts.Fetched{URL: "https://mta-sts." + d + "/.well-known/mta-sts.txt", Status: 200, ContentType: "text/plain", Body: f.body}, nil
}

func zone() *resolver.Fake {
	f := resolver.NewFake().
		MX("example.com", 10, "mx1.example.com").
		MX("example.com", 20, "mx2.example.com").
		Addr("mx1.example.com", "192.0.2.10", "2001:db8::10").
		Addr("mx2.example.com", "192.0.2.20").
		TXT("example.com", "v=spf1 mx include:_spf.provider.net -all").
		TXT("_spf.provider.net", "v=spf1 ip4:198.51.100.0/24 ~all").
		TXT("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:dmarc@example.com").
		TXT("_mta-sts.example.com", "v=STSv1; id=20261204").
		TXT("_smtp._tls.example.com", "v=TLSRPTv1; rua=mailto:tls@example.com").
		TXT("weak._domainkey.example.com", "v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDwIRP/UC3SBsEmGqZ9ZJW3/DkMoGeLnQg1fWn7/zYtIxN2SnFCjxOCKG9v3b4jYfcTNh5ijSsq631uBItLa7od+v/RtdC2UzJ1lWT947qR+Rcac2gbto/NMqJ0fzfVjH4OuKhitdY9tf6mcwGjaNBcWToIMmPSPDdQPNUYckcQ2QIDAQAB").
		TXT("example.org", "v=spf1 +all")
	f.SecureZones = []string{"example.com"}
	return f
}

const policy = "version: STSv1\nmode: enforce\nmx: *.example.com\nmax_age: 1209600\n"

func run(t *testing.T, deps *Deps, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(context.Background(), append([]string{"--resolver", "192.0.2.53"}, args...), &out, &errb, deps)
	return code, out.String(), errb.String()
}

func TestTextReport(t *testing.T) {
	deps := &Deps{Exchanger: wire{zone()}, Fetcher: fetcher{policy}}
	code, out, errs := run(t, deps, "example.com", "--dkim-selector", "weak", "--no-dkim-probe")
	if code != ExitWarning {
		t.Fatalf("exit %d, stderr %q\n%s", code, errs, out)
	}
	for _, want := range []string{
		"example.com  WARNING",
		"DNSSEC: validated",
		"MX       10 mx1.example.com (192.0.2.10, 2001:db8::10)",
		"SPF      v=spf1 mx include:_spf.provider.net -all  (lookups 2/10, void 0/2)",
		"DMARC    v=DMARC1; p=reject",
		"DKIM     weak (rsa 1024)",
		"MTA-STS  enforce, max_age 1209600, mx: *.example.com (id 20261204)",
		"TLS-RPT  v=TLSRPTv1",
		"WARN  dkim     weak._domainkey.example.com: RSA key of 1024 bits",
		"info  dane",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestJSONAndExitCodes(t *testing.T) {
	deps := &Deps{Exchanger: wire{zone()}, Fetcher: fetcher{}}
	code, out, _ := run(t, deps, "--json", "example.org", "example.com", "EXAMPLE.org.", "--no-dkim-probe")
	if code != ExitCritical {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var reps []map[string]any
	if err := json.Unmarshal([]byte(out), &reps); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(reps) != 2 || reps[0]["domain"] != "example.org" || reps[0]["status"] != "critical" {
		t.Fatalf("reports = %v", reps)
	}
	spf := reps[1]["spf"].(map[string]any)
	if spf["lookups"].(float64) != 2 || spf["all"] != "-all" {
		t.Errorf("spf = %v", spf)
	}
	fs := reps[0]["findings"].([]any)
	if f := fs[0].(map[string]any); f["severity"] != "critical" || f["check"] != "spf" {
		t.Errorf("first finding = %v", f)
	}
}

func TestUsageErrors(t *testing.T) {
	deps := &Deps{Exchanger: wire{zone()}, Fetcher: fetcher{}}
	for _, args := range [][]string{
		{},
		{"localhost"},
		{"exa mple.com"},
		{"example.com", "--skip", "nope"},
		{"example.com", "--timeout", "0s"},
		{"example.com", "--smtp-port", "70000"},
		{"example.com", "--cert-warn", "soon"},
		{"example.com", "--cert-warn", "NaNd"},
		{"example.com", "--dkim-selector", "a..b"},
		{"example.com", "--resolver", "dns.example.net"},
		{"--file", "/nonexistent/domains.txt"},
		{"--bogus"},
	} {
		if code, _, _ := run(t, deps, args...); code != ExitUnknown {
			t.Errorf("%v: exit %d, want 3", args, code)
		}
	}
	var out bytes.Buffer
	if code := Run(context.Background(), []string{"--version"}, &out, &out, deps); code != 0 || !strings.Contains(out.String(), Version) {
		t.Errorf("--version: %d %q", code, out.String())
	}
	out.Reset()
	if code := Run(context.Background(), []string{"--help"}, &out, &out, deps); code != 0 || !strings.Contains(out.String(), "Exit codes") {
		t.Errorf("--help: %d", code)
	}
}

func TestFileAndSkip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "domains.txt")
	if err := os.WriteFile(p, []byte("# fleet\nexample.com  # main\n\nexample.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := zone()
	deps := &Deps{Exchanger: wire{f}, Fetcher: fetcher{policy}}
	code, out, _ := run(t, deps, "--file", p, "--skip", "dkim,dane", "--skip=tls-rpt", "--json")
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var reps []map[string]any
	if err := json.Unmarshal([]byte(out), &reps); err != nil || len(reps) != 1 {
		t.Errorf("want one report (duplicates removed), got %d: %v", len(reps), err)
	}
	if f.Calls["_25._tcp.mx1.example.com. TLSA"] != 0 || f.Calls["_smtp._tls.example.com. TXT"] != 0 {
		t.Errorf("skipped checks queried DNS: %v", f.Calls)
	}
}

func TestResolverFailureIsUnknown(t *testing.T) {
	f := zone().Fail("example.com", dnswire.TypeMX, errors.New("boom")).Fail("example.com", dnswire.TypeTXT, errors.New("boom"))
	deps := &Deps{Exchanger: wire{f}, Fetcher: fetcher{policy}}
	code, out, _ := run(t, deps, "example.com", "--no-dkim-probe", "--skip", "dane")
	if code != ExitUnknown || !strings.Contains(out, "SERVFAIL") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestSMTPEndToEnd(t *testing.T) {
	now := time.Now()
	pki, err := smtptest.NewTestPKI([]string{"mx1.example.com", "mx2.example.com"}, now.Add(-time.Hour), now.Add(200*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := smtptest.StartTestSMTP(&pki.Cert)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	f := zone().
		Addr("mx1.example.com", "127.0.0.1").
		TLSA("_25._tcp.mx1.example.com", 2, 1, 1, dane.Association(pki.CA, 1, 1)).
		TLSA("_25._tcp.mx2.example.com", 3, 1, 1, make([]byte, 32))
	// mx2 only has a documentation address: point it at the test server
	// too through the dialer.
	deps := &Deps{Exchanger: wire{f}, Fetcher: fetcher{policy},
		Prober: &dane.Prober{Port: srv.Port(), Roots: pki.Pool, Dial: loopbackDial}}
	code, out, _ := run(t, deps, "example.com", "--smtp", "--no-dkim-probe", "--helo", "probe.example.org")
	if code != ExitCritical {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{
		"10 mx1.example.com (192.0.2.10, 127.0.0.1, 2001:db8::10) [DANE valid]",
		"20 mx2.example.com (192.0.2.20) [DANE mismatch]",
		"CRIT  dane     mx2.example.com: no TLSA record matches",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestParseDays(t *testing.T) {
	for in, want := range map[string]time.Duration{"14d": 14 * 24 * time.Hour, "0.5d": 12 * time.Hour, "72h": 72 * time.Hour, "0": 0} {
		got, err := parseDays(in)
		if err != nil || got != want {
			t.Errorf("parseDays(%q) = %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"-1d", "1e9d", "xd", "-5h", "Infd"} {
		if _, err := parseDays(bad); err == nil {
			t.Errorf("parseDays(%q) accepted", bad)
		}
	}
}
