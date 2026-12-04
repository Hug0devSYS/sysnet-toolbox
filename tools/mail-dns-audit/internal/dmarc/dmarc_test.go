package dmarc

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/resolver"
)

func TestParse(t *testing.T) {
	r, err := Parse("v=DMARC1; p=Reject; sp=quarantine; np=reject; pct=50; adkim=s; aspf=r; rua=mailto:a@example.com!10m, mailto:b@example.net; ruf=mailto:f@example.com; fo=0:1:d:s; ri=86400; rf=afrf; t=n; psd=n; foo=bar;")
	if err != nil {
		t.Fatal(err)
	}
	want := &Record{Policy: "reject", SubdomainPolicy: "quarantine", NonexistPolicy: "reject", Pct: 50, ADKIM: "s", ASPF: "r",
		RUA: []string{"mailto:a@example.com", "mailto:b@example.net"}, RUF: []string{"mailto:f@example.com"}, Unknown: []string{"foo"}}
	if !reflect.DeepEqual(r, want) {
		t.Errorf("got %+v\nwant %+v", r, want)
	}
	r, err = Parse("v=DMARC1;p=none")
	if err != nil || r.Pct != 100 || r.ADKIM != "r" {
		t.Errorf("defaults: %+v %v", r, err)
	}
}

func TestParseInvalid(t *testing.T) {
	for _, s := range []string{
		"v=DMARC2; p=none",
		"p=none; v=DMARC1",
		"v=DMARC1; p=block",
		"v=DMARC1; p=none; p=reject",
		"v=DMARC1; p=none; pct=101",
		"v=DMARC1; p=none; pct=abc",
		"v=DMARC1; p=none; adkim=x",
		"v=DMARC1; p=none; rua=dmarc@example.com",
		"v=DMARC1; p=none; rua=mailto:nobody",
		"v=DMARC1; p=none; rua=mailto:a@example.com!lots",
		"v=DMARC1; p=none; fo=2",
		"v=DMARC1; p=none; t=maybe",
		"v=DMARC1; p=none; ri=0",
		"v=DMARC1; p",
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) accepted an invalid record", s)
		}
	}
}

func TestCandidates(t *testing.T) {
	got := candidates("a.b.c.d.e.f.g.h.i.example.com.", "")
	// More than 7 labels: the walk restarts at the 7 rightmost labels.
	want := []string{"a.b.c.d.e.f.g.h.i.example.com.", "e.f.g.h.i.example.com.",
		"f.g.h.i.example.com.", "g.h.i.example.com.", "h.i.example.com.", "i.example.com.", "example.com."}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("tree walk = %v", got)
	}
	if got := candidates("example.com.", ""); !reflect.DeepEqual(got, []string{"example.com."}) {
		t.Errorf("org domain walk = %v", got)
	}
	if got := candidates("mail.example.co.uk.", "example.co.uk"); !reflect.DeepEqual(got, []string{"mail.example.co.uk.", "example.co.uk."}) {
		t.Errorf("explicit org = %v", got)
	}
}

func has(fs finding.List, sev finding.Severity, sub string) bool {
	for _, f := range fs {
		if f.Severity == sev && strings.Contains(f.Message, sub) {
			return true
		}
	}
	return false
}

func dump(fs finding.List) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "\n  %s %s", f.Severity, f.Message)
	}
	return b.String()
}

func TestAudit(t *testing.T) {
	ctx := context.Background()
	f := resolver.NewFake().
		TXT("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:dmarc@example.com,mailto:x@reports.example.com")
	r := Audit(ctx, f, "example.com", "")
	if finding.Status(r.Findings) != finding.OK || r.Effective != "reject" || r.FoundAt != "example.com" {
		t.Fatalf("healthy: %+v%s", r, dump(r.Findings))
	}

	cases := map[string]struct {
		setup  func(*resolver.Fake)
		domain string
		sev    finding.Severity
		want   string
	}{
		"missing": {func(f *resolver.Fake) {}, "example.com", finding.Warning, "no DMARC policy"},
		"none":    {func(f *resolver.Fake) { f.TXT("_dmarc.example.com", "v=DMARC1; p=none; rua=mailto:d@example.com") }, "example.com", finding.Warning, "p=none"},
		"pct": {func(f *resolver.Fake) {
			f.TXT("_dmarc.example.com", "v=DMARC1; p=reject; pct=20; rua=mailto:d@example.com")
		}, "example.com", finding.Warning, "pct=20"},
		"no rua": {func(f *resolver.Fake) { f.TXT("_dmarc.example.com", "v=DMARC1; p=reject") }, "example.com", finding.Warning, "no rua"},
		"weak sp": {func(f *resolver.Fake) {
			f.TXT("_dmarc.example.com", "v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com")
		}, "example.com", finding.Warning, "sp=none is weaker"},
		"testing": {func(f *resolver.Fake) {
			f.TXT("_dmarc.example.com", "v=DMARC1; p=reject; t=y; rua=mailto:d@example.com")
		}, "example.com", finding.Warning, "t=y"},
		"duplicate": {func(f *resolver.Fake) {
			f.TXT("_dmarc.example.com", "v=DMARC1; p=reject").TXT("_dmarc.example.com", "v=DMARC1; p=none")
		}, "example.com", finding.Critical, "2 DMARC records"},
		"invalid":  {func(f *resolver.Fake) { f.TXT("_dmarc.example.com", "v=DMARC1; p=rejected") }, "example.com", finding.Critical, "invalid DMARC record"},
		"no p":     {func(f *resolver.Fake) { f.TXT("_dmarc.example.com", "v=DMARC1; rua=mailto:d@example.com") }, "example.com", finding.Warning, "p tag is missing"},
		"no p rua": {func(f *resolver.Fake) { f.TXT("_dmarc.example.com", "v=DMARC1; adkim=s") }, "example.com", finding.Critical, "record is ignored"},
		"external unauthorised": {func(f *resolver.Fake) {
			f.TXT("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:r@dmarc-vendor.net")
		}, "example.com", finding.Warning, "example.com._report._dmarc.dmarc-vendor.net"},
		"inherited sp": {func(f *resolver.Fake) {
			f.TXT("_dmarc.example.com", "v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.com")
		}, "shop.eu.example.com", finding.Info, "effective p=quarantine"},
		"temp error": {func(f *resolver.Fake) {
			f.Fail("_dmarc.example.com", dnswire.TypeTXT, errors.New("SERVFAIL"))
		}, "example.com", finding.Unknown, "failed"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := resolver.NewFake()
			c.setup(f)
			r := Audit(ctx, f, c.domain, "")
			if !has(r.Findings, c.sev, c.want) {
				t.Fatalf("want %s %q:%s", c.sev, c.want, dump(r.Findings))
			}
		})
	}
}

func TestAuthorisedExternalDestination(t *testing.T) {
	f := resolver.NewFake().
		TXT("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:r@dmarc-vendor.net; ruf=mailto:f@dmarc-vendor.net").
		TXT("*._report._dmarc.dmarc-vendor.net", "v=DMARC1")
	// The fake has no wildcard support: publish the exact name.
	f.TXT("example.com._report._dmarc.dmarc-vendor.net", "v=DMARC1;")
	r := Audit(context.Background(), f, "example.com", "")
	if finding.Status(r.Findings) != finding.OK {
		t.Fatalf("findings:%s", dump(r.Findings))
	}
	if n := f.Calls["example.com._report._dmarc.dmarc-vendor.net. TXT"]; n != 1 {
		t.Errorf("authorisation queried %d times, want 1 (deduplicated)", n)
	}
}

func TestTreeWalkStopsAtFirstRecord(t *testing.T) {
	f := resolver.NewFake().
		TXT("_dmarc.eu.example.com", "v=DMARC1; p=quarantine; rua=mailto:d@example.com").
		TXT("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:d@example.com")
	r := Audit(context.Background(), f, "a.b.eu.example.com", "")
	if r.FoundAt != "eu.example.com" || r.Effective != "quarantine" {
		t.Fatalf("found at %q effective %q", r.FoundAt, r.Effective)
	}
	if f.Calls["_dmarc.example.com. TXT"] != 0 {
		t.Error("walk continued past the first record")
	}
}
