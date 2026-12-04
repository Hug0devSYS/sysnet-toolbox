package mtasts

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/resolver"
)

const goodPolicy = "version: STSv1\r\nmode: enforce\r\nmx: mx1.example.com\r\nmx: *.mail.example.net\r\nmax_age: 604800\r\n"

func TestParsePolicy(t *testing.T) {
	p, err := ParsePolicy(goodPolicy)
	if err != nil || p.Mode != "enforce" || p.MaxAge != 604800 || len(p.MX) != 2 {
		t.Fatalf("%+v %v", p, err)
	}
	if p, err := ParsePolicy("version: STSv1\nmode: none\nmax_age: 0\n"); err != nil || p.Mode != "none" {
		t.Errorf("mode none without mx: %+v %v", p, err)
	}
	for _, bad := range []string{
		"mode: enforce\nmx: a.example.com\nmax_age: 1\n",
		"version: STSv2\nmode: enforce\nmx: a.example.com\nmax_age: 1\n",
		"version: STSv1\nmode: strict\nmx: a.example.com\nmax_age: 1\n",
		"version: STSv1\nmode: enforce\nmx: a.example.com\n",
		"version: STSv1\nmode: enforce\nmax_age: 1\n",
		"version: STSv1\nmode: enforce\nmx: a.example.com\nmax_age: 31557601\n",
		"version: STSv1\nmode: enforce\nmx: a.example.com\nmax_age: -1\n",
		"version: STSv1\nmode: enforce\nmx: mx*.example.com\nmax_age: 1\n",
		"version: STSv1\nmode: enforce\nmx: *.*.example.com\nmax_age: 1\n",
		"version: STSv1\nmode: enforce\nmode: testing\nmx: a.example.com\nmax_age: 1\n",
		"<html>not found</html>",
	} {
		if _, err := ParsePolicy(bad); err == nil {
			t.Errorf("ParsePolicy(%q) accepted", bad)
		}
	}
}

func TestMatches(t *testing.T) {
	for _, c := range []struct {
		p, h string
		ok   bool
	}{
		{"mx1.example.com", "MX1.example.com.", true},
		{"*.example.com", "mx1.example.com", true},
		{"*.example.com", "a.b.example.com", false},
		{"*.example.com", "example.com", false},
		{"mx1.example.com", "mx2.example.com", false},
	} {
		if got := Matches(c.p, c.h); got != c.ok {
			t.Errorf("Matches(%q, %q) = %t", c.p, c.h, got)
		}
	}
}

type fakeFetcher struct {
	f   *Fetched
	err error
}

func (f fakeFetcher) Fetch(context.Context, string) (*Fetched, error) { return f.f, f.err }

func ok(body string) fakeFetcher {
	return fakeFetcher{f: &Fetched{URL: "https://mta-sts.example.com/.well-known/mta-sts.txt", Status: 200, ContentType: "text/plain; charset=utf-8", Body: body}}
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
	mx := []string{"mx1.example.com", "eu.mail.example.net"}
	withTXT := func() *resolver.Fake {
		return resolver.NewFake().TXT("_mta-sts.example.com", "v=STSv1; id=20261204T1200")
	}

	r := Audit(ctx, withTXT(), ok(goodPolicy), "example.com", mx)
	if finding.Status(r.Findings) != finding.OK || !r.Enforced() || r.ID != "20261204T1200" {
		t.Fatalf("healthy: %+v%s", r, dump(r.Findings))
	}

	cases := map[string]struct {
		res  *resolver.Fake
		f    Fetcher
		mx   []string
		sev  finding.Severity
		want string
	}{
		"not covered enforce": {withTXT(), ok(goodPolicy), []string{"mx9.example.org"}, finding.Critical, "mx9.example.org MX host is not covered"},
		"not covered testing": {withTXT(), ok(strings.Replace(goodPolicy, "enforce", "testing", 1)), []string{"mx9.example.org"}, finding.Warning, "not covered"},
		"testing info":        {withTXT(), ok(strings.Replace(goodPolicy, "enforce", "testing", 1)), mx, finding.Info, "mode is testing"},
		"fetch error":         {withTXT(), fakeFetcher{err: errors.New("x509: certificate signed by unknown authority")}, mx, finding.Critical, "unknown authority"},
		"404":                 {withTXT(), fakeFetcher{f: &Fetched{URL: "u", Status: 404}}, mx, finding.Critical, "HTTP 404"},
		"redirect":            {withTXT(), fakeFetcher{f: &Fetched{URL: "u", Status: 301, Body: "https://www.example.com/"}}, mx, finding.Critical, "redirects are not followed"},
		"bad policy":          {withTXT(), ok("hello"), mx, finding.Critical, "invalid policy"},
		"short max_age":       {withTXT(), ok(strings.Replace(goodPolicy, "604800", "3600", 1)), mx, finding.Warning, "max_age=3600"},
		"content type":        {withTXT(), fakeFetcher{f: &Fetched{URL: "u", Status: 200, ContentType: "text/html", Body: goodPolicy}}, mx, finding.Warning, "text/html"},
		"txt missing":         {resolver.NewFake(), ok(goodPolicy), mx, finding.Warning, "TXT record is missing"},
		"bad id":              {resolver.NewFake().TXT("_mta-sts.example.com", "v=STSv1; id=2026-12-04"), ok(goodPolicy), mx, finding.Critical, "alphanumeric"},
		"two txt": {resolver.NewFake().TXT("_mta-sts.example.com", "v=STSv1; id=1").TXT("_mta-sts.example.com", "v=STSv1; id=2"),
			ok(goodPolicy), mx, finding.Critical, "2 _mta-sts TXT records"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := Audit(ctx, c.res, c.f, "example.com", c.mx)
			if !has(r.Findings, c.sev, c.want) {
				t.Fatalf("want %s %q:%s", c.sev, c.want, dump(r.Findings))
			}
		})
	}
	// No TXT and no policy: nothing to say (MTA-STS is optional).
	r = Audit(ctx, resolver.NewFake(), fakeFetcher{err: errors.New("no such host")}, "example.com", mx)
	if len(r.Findings) != 0 || r.Active() {
		t.Fatalf("absent MTA-STS:%s", dump(r.Findings))
	}
}

func TestTLSRPT(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		rec    []string
		needed bool
		sev    finding.Severity
		want   string
	}{
		{nil, true, finding.Warning, "no TLS-RPT record"},
		{nil, false, finding.Info, "no TLS-RPT record"},
		{[]string{"v=TLSRPTv1; rua=mailto:tls@example.com,https://report.example.net/tls"}, true, finding.OK, ""},
		{[]string{"v=TLSRPTv1; rua=tls@example.com"}, true, finding.Critical, "invalid rua URI"},
		{[]string{"v=TLSRPTv1;"}, true, finding.Critical, "missing rua"},
		{[]string{"v=TLSRPTv1; rua=mailto:a@example.com", "v=TLSRPTv1; rua=mailto:b@example.com"}, true, finding.Critical, "2 TLS-RPT records"},
	}
	for _, c := range cases {
		f := resolver.NewFake()
		for _, r := range c.rec {
			f.TXT("_smtp._tls.example.com", r)
		}
		res := &Result{}
		AuditTLSRPT(ctx, f, "example.com", c.needed, res)
		if c.sev == finding.OK {
			if len(res.Findings) != 0 || len(res.RUA) != 2 {
				t.Errorf("%v: rua=%v%s", c.rec, res.RUA, dump(res.Findings))
			}
			continue
		}
		if !has(res.Findings, c.sev, c.want) {
			t.Errorf("%v: want %s %q:%s", c.rec, c.sev, c.want, dump(res.Findings))
		}
	}
}

// testFetcher points mta-sts.example.com at an httptest TLS server.
func testFetcher(srv *httptest.Server) *HTTPFetcher {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	addr := srv.Listener.Addr().String()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com"},
	}
	return NewHTTPFetcher(2*time.Second, tr)
}

func TestHTTPFetcher(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != "/.well-known/mta-sts.txt":
			http.NotFound(w, r)
		case r.Host == "mta-sts.redirect.test":
			http.Redirect(w, r, "https://elsewhere.test/policy", http.StatusFound)
		case r.Host == "mta-sts.big.test":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(strings.Repeat("x", maxPolicySize+10)))
		default:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(goodPolicy))
		}
	}))
	defer srv.Close()
	f := testFetcher(srv)
	ctx := context.Background()
	got, err := f.Fetch(ctx, "example.com")
	if err != nil || got.Status != 200 || got.Body != goodPolicy || got.URL != "https://mta-sts.example.com/.well-known/mta-sts.txt" {
		t.Fatalf("%+v %v", got, err)
	}
	got, err = f.Fetch(ctx, "redirect.test")
	if err != nil || got.Status != http.StatusFound || got.Body != "https://elsewhere.test/policy" {
		t.Fatalf("redirect: %+v %v", got, err)
	}
	if _, err = f.Fetch(ctx, "big.test"); err == nil {
		t.Fatal("oversized policy accepted")
	}
	// Certificate verification is on: an unknown CA fails.
	strict := NewHTTPFetcher(2*time.Second, &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	if _, err := strict.Fetch(ctx, "example.com"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("untrusted certificate accepted: %v", err)
	}
}
