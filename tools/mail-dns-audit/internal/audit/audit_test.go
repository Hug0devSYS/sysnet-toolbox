package audit

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dane"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/mtasts"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/resolver"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/smtptest"
)

type fetcher struct {
	body string
	err  error
}

func (f fetcher) Fetch(_ context.Context, d string) (*mtasts.Fetched, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.body == "" {
		return nil, fmt.Errorf("dial tcp: lookup mta-sts.%s: no such host", d)
	}
	return &mtasts.Fetched{URL: "https://mta-sts." + d + "/.well-known/mta-sts.txt", Status: 200, ContentType: "text/plain", Body: f.body}, nil
}

// healthy returns a well configured domain with one MX on 127.0.0.1.
func healthy() *resolver.Fake {
	f := resolver.NewFake().
		MX("example.com", 10, "mx.example.com").
		Addr("mx.example.com", "127.0.0.1").
		TXT("example.com", "v=spf1 mx -all").
		TXT("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:dmarc@example.com").
		TXT("_mta-sts.example.com", "v=STSv1; id=1").
		TXT("_smtp._tls.example.com", "v=TLSRPTv1; rua=mailto:tls@example.com")
	f.SecureZones = []string{"example.com"}
	return f
}

const policy = "version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 604800\n"

func cfg(f *resolver.Fake) Config {
	return Config{Resolver: f, Fetcher: fetcher{body: policy}, ProbeSelectors: false}
}

func has(r *Report, sev finding.Severity, check, sub string) bool {
	for _, f := range r.Findings {
		if f.Severity == sev && f.Check == check && strings.Contains(f.Subject+" "+f.Message, sub) {
			return true
		}
	}
	return false
}

func dump(r *Report) string {
	var b strings.Builder
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "\n  %s %s %s: %s", f.Severity, f.Check, f.Subject, f.Message)
	}
	return b.String()
}

func TestHealthy(t *testing.T) {
	r := Run(context.Background(), cfg(healthy()), "Example.COM.")
	// Loopback MX address and no IPv6 are expected with this fixture.
	for _, f := range r.Findings {
		if f.Severity > finding.Info && !strings.Contains(f.Message, "non-routable") {
			t.Errorf("unexpected finding %s %s: %s", f.Severity, f.Check, f.Message)
		}
	}
	if r.Domain != "example.com" || !r.DNSSEC || len(r.MX) != 1 || r.MX[0].Addresses[0] != "127.0.0.1" {
		t.Fatalf("%+v", r)
	}
	if !has(r, finding.Info, "dane", "no MX host publishes TLSA") {
		t.Errorf("missing DANE suggestion:%s", dump(r))
	}
	if r.MTASTS == nil || !r.MTASTS.Enforced() || r.MTASTS.TLSRPT == "" {
		t.Errorf("mta-sts = %+v", r.MTASTS)
	}
}

func TestMXProblems(t *testing.T) {
	ctx := context.Background()
	r := Run(ctx, cfg(resolver.NewFake()), "nowhere.example")
	if r.Status != finding.Critical || !has(r, finding.Critical, "mx", "does not exist") || r.SPF != nil {
		t.Fatalf("NXDOMAIN:%s", dump(r))
	}

	f := resolver.NewFake().
		MX("example.com", 10, "alias.example.com").CNAME("alias.example.com", "real.example.net").Addr("real.example.net", "192.0.2.25", "2001:db8::25").
		MX("example.com", 20, "192.0.2.26").
		MX("example.com", 30, "gone.example.com").
		TXT("example.com", "v=spf1 -all")
	r = Run(ctx, cfg(f), "example.com")
	for _, w := range []struct {
		sev      finding.Severity
		check, s string
	}{
		{finding.Warning, "mx", "CNAME to real.example.net"},
		{finding.Critical, "mx", "IP address literal"},
		{finding.Warning, "mx", "gone.example.com MX host has no A/AAAA"},
	} {
		if !has(r, w.sev, w.check, w.s) {
			t.Errorf("missing %s %s %q:%s", w.sev, w.check, w.s, dump(r))
		}
	}
	if has(r, finding.Info, "mx", "IPv6") {
		t.Error("IPv6 reported missing although real.example.net has AAAA")
	}

	f = resolver.NewFake().MX("example.com", 10, "gone.example.com").TXT("example.com", "v=spf1 -all")
	r = Run(ctx, cfg(f), "example.com")
	if !has(r, finding.Critical, "mx", "no MX host resolves") {
		t.Errorf("unresolvable MX:%s", dump(r))
	}

	f = resolver.NewFake().Addr("example.com", "192.0.2.80").TXT("example.com", "v=spf1 -all")
	r = Run(ctx, cfg(f), "example.com")
	if !r.ImplicitMX || !has(r, finding.Warning, "mx", "implicit MX") {
		t.Errorf("implicit MX:%s", dump(r))
	}
}

func TestNullMX(t *testing.T) {
	ctx := context.Background()
	f := resolver.NewFake().MX("parked.example", 0, ".").TXT("parked.example", "v=spf1 mx ~all")
	c := cfg(f)
	c.ProbeSelectors = true
	r := Run(ctx, c, "parked.example")
	if !r.NullMX || r.MTASTS != nil || r.DKIM != nil || len(r.MX) != 0 {
		t.Fatalf("null MX: %+v", r)
	}
	if !has(r, finding.Info, "spf", "\"v=spf1 -all\"") || !has(r, finding.Info, "dmarc", "p=reject") {
		t.Errorf("advice missing:%s", dump(r))
	}
	f = resolver.NewFake().MX("parked.example", 0, ".").MX("parked.example", 10, "mx.parked.example").Addr("mx.parked.example", "192.0.2.1")
	r = Run(ctx, cfg(f), "parked.example")
	if !has(r, finding.Critical, "mx", "null MX (\".\") mixed") {
		t.Errorf("mixed null MX:%s", dump(r))
	}
}

func TestDANEWithoutProbe(t *testing.T) {
	ctx := context.Background()
	h32 := make([]byte, 32)
	f := healthy().TLSA("_25._tcp.mx.example.com", 3, 1, 1, h32).TLSA("_25._tcp.mx.example.com", 1, 1, 1, h32)
	r := Run(ctx, cfg(f), "example.com")
	if r.MX[0].DANE != "active" || len(r.MX[0].TLSA) != 2 || !has(r, finding.Warning, "dane", "PKIX-EE") {
		t.Fatalf("dane=%q:%s", r.MX[0].DANE, dump(r))
	}
	// Unsigned zone: TLSA records are useless.
	f = healthy().TLSA("_25._tcp.mx.example.com", 3, 1, 1, h32)
	f.SecureZones = nil
	r = Run(ctx, cfg(f), "example.com")
	if r.MX[0].DANE != "insecure" || !has(r, finding.Warning, "dane", "not DNSSEC-validated") {
		t.Fatalf("dane=%q:%s", r.MX[0].DANE, dump(r))
	}
	// Only unusable records.
	f = healthy().TLSA("_25._tcp.mx.example.com", 3, 1, 1, h32[:5])
	r = Run(ctx, cfg(f), "example.com")
	if r.MX[0].DANE != "unusable" || !has(r, finding.Warning, "dane", "no usable TLSA") {
		t.Fatalf("dane=%q:%s", r.MX[0].DANE, dump(r))
	}
	// DANE without TLS-RPT: the missing record becomes a warning.
	r = Run(ctx, Config{Resolver: withoutTLSRPT(), Fetcher: fetcher{}}, "example.com")
	if !has(r, finding.Warning, "tls-rpt", "no TLS-RPT record") {
		t.Fatalf("tls-rpt:%s", dump(r))
	}
}

// withoutTLSRPT rebuilds the healthy fixture without TLS-RPT and MTA-STS.
func withoutTLSRPT() *resolver.Fake {
	f := resolver.NewFake().
		MX("example.com", 10, "mx.example.com").
		Addr("mx.example.com", "127.0.0.1").
		TXT("example.com", "v=spf1 mx -all").
		TXT("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:dmarc@example.com").
		TLSA("_25._tcp.mx.example.com", 3, 1, 1, make([]byte, 32))
	f.SecureZones = []string{"example.com"}
	return f
}

func probeSetup(t *testing.T, names ...string) (*smtptest.TestPKI, *smtptest.TestSMTP, *dane.Prober) {
	t.Helper()
	now := time.Now()
	p, err := smtptest.NewTestPKI(names, now.Add(-time.Hour), now.Add(10*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := smtptest.StartTestSMTP(&p.Cert)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return p, srv, &dane.Prober{Port: srv.Port(), Timeout: 3 * time.Second, Roots: p.Pool}
}

func TestSMTPProbe(t *testing.T) {
	ctx := context.Background()
	p, _, pr := probeSetup(t, "mx.example.com")

	// DANE-EE matching the live key, MTA-STS enforce, valid PKIX name.
	f := healthy().TLSA("_25._tcp.mx.example.com", 3, 1, 1, dane.Association(p.Leaf, 1, 1))
	c := cfg(f)
	c.Prober = pr
	r := Run(ctx, c, "example.com")
	if r.MX[0].DANE != "valid" || r.MX[0].SMTP == nil || !r.MX[0].SMTP.PKIXValid {
		t.Fatalf("dane=%q smtp=%+v:%s", r.MX[0].DANE, r.MX[0].SMTP, dump(r))
	}
	if !has(r, finding.Warning, "smtp", "certificate expires in 9 days") {
		t.Errorf("expiry warning missing:%s", dump(r))
	}

	// Stale TLSA after a key rollover.
	f = healthy().TLSA("_25._tcp.mx.example.com", 3, 1, 1, make([]byte, 32))
	c = cfg(f)
	c.Prober = pr
	r = Run(ctx, c, "example.com")
	if r.MX[0].DANE != "mismatch" || r.Status != finding.Critical || !has(r, finding.Critical, "dane", "no TLSA record matches") {
		t.Fatalf("mismatch:%s", dump(r))
	}
}

func TestSMTPProbeMTASTSName(t *testing.T) {
	ctx := context.Background()
	_, _, pr := probeSetup(t, "other.example.net")
	c := cfg(healthy())
	c.Prober = pr
	r := Run(ctx, c, "example.com")
	if !has(r, finding.Critical, "mta-sts", "not valid for MTA-STS") {
		t.Fatalf("enforce:%s", dump(r))
	}
	c.Fetcher = fetcher{body: strings.Replace(policy, "enforce", "testing", 1)}
	r = Run(ctx, c, "example.com")
	if !has(r, finding.Warning, "mta-sts", "not valid for MTA-STS") || has(r, finding.Critical, "mta-sts", "") {
		t.Fatalf("testing:%s", dump(r))
	}
	// Neither MTA-STS nor DANE: only informational.
	r = Run(ctx, Config{Resolver: healthy(), Fetcher: fetcher{}, Prober: pr}, "example.com")
	if !has(r, finding.Info, "smtp", "opportunistic TLS") {
		t.Fatalf("opportunistic:%s", dump(r))
	}
}

func TestSMTPNoSTARTTLSAndUnreachable(t *testing.T) {
	ctx := context.Background()
	_, srv, pr := probeSetup(t, "mx.example.com")
	srv.Set(smtptest.Options{NoSTARTTLS: true})
	c := cfg(healthy())
	c.Prober = pr
	r := Run(ctx, c, "example.com")
	if !has(r, finding.Critical, "smtp", "STARTTLS is not offered") {
		t.Fatalf("no STARTTLS with enforced MTA-STS:%s", dump(r))
	}
	srv.Close()
	r = Run(ctx, c, "example.com")
	if r.Status != finding.Unknown || !has(r, finding.Unknown, "smtp", "port 25 is often filtered") {
		t.Fatalf("unreachable:%s", dump(r))
	}
}

func TestSkipAndBudget(t *testing.T) {
	c := cfg(healthy())
	c.Skip = map[string]bool{"spf": true, "dmarc": true, "mta-sts": true, "tls-rpt": true, "dane": true}
	r := Run(context.Background(), c, "example.com")
	if r.SPF != nil || r.DMARC != nil || r.MTASTS != nil {
		t.Fatalf("skipped checks ran: %+v", r)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond)
	r = Run(ctx, cfg(healthy()), "example.com")
	if r.Status != finding.Unknown || !has(r, finding.Unknown, "audit", "time budget exhausted") {
		t.Fatalf("budget:%s", dump(r))
	}
}

func TestFindingOrder(t *testing.T) {
	f := healthy()
	r := Run(context.Background(), Config{Resolver: f, Fetcher: fetcher{}}, "example.com")
	for i := 1; i < len(r.Findings); i++ {
		if r.Findings[i].Severity > r.Findings[i-1].Severity {
			t.Fatalf("findings not sorted by severity:%s", dump(r))
		}
	}
}
