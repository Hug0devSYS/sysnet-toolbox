package spf

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/resolver"
)

func TestParseValid(t *testing.T) {
	for _, rec := range []string{
		"v=spf1",
		"V=SPF1 -ALL",
		"v=spf1  ip4:192.0.2.0/24   ip6:2001:db8::/32 -all",
		"v=spf1 a mx a:mail.example.com/28 mx//64 a/24//48 ~all",
		"v=spf1 include:_spf.google.com include:spf.protection.outlook.com -all",
		"v=spf1 exists:%{i}._spf.%{d} -all",
		"v=spf1 exists:%{ir}.%{l1r+-}._spf.%{d2} ?all",
		"v=spf1 a:%{d}/24 -all",
		"v=spf1 redirect=_spf.example.com",
		"v=spf1 -all exp=explain._spf.%{d}",
		"v=spf1 ptr:example.com -all",
		"v=spf1 foo=bar -all",
		"v=spf1 include:example.com.",
	} {
		if _, err := Parse(rec); err != nil {
			t.Errorf("Parse(%q): %v", rec, err)
		}
	}
}

func TestParseInvalid(t *testing.T) {
	for _, rec := range []string{
		"v=spf10",
		"spf1 -all",
		"v=spf1 include",
		"v=spf1 include:",
		"v=spf1 include:localhost",
		"v=spf1 include:example.123",
		"v=spf1 ip4:192.0.2.0/33",
		"v=spf1 ip4:192.0.2.0/024",
		"v=spf1 ip4:2001:db8::1",
		"v=spf1 ip6:192.0.2.1",
		"v=spf1 ip4:192.0.2.300",
		"v=spf1 a/",
		"v=spf1 mx//129",
		"v=spf1 all:example.com",
		"v=spf1 allow",
		"v=spf1 +include:%{z}.example.com",
		"v=spf1 exists:%{i",
		"v=spf1 exists:%x.example.com",
		"v=spf1 redirect=a.example.com redirect=b.example.com",
		"v=spf1 exp=a.example.com exp=b.example.com",
		"v=spf1 -all\x01",
	} {
		if _, err := Parse(rec); err == nil {
			t.Errorf("Parse(%q) accepted an invalid record", rec)
		}
	}
}

func TestParseDetails(t *testing.T) {
	r, err := Parse("v=spf1 -a:mail.example.com/24//64 ~mx ip6:2001:db8::/48 redirect=_spf.example.com")
	if err != nil {
		t.Fatal(err)
	}
	a := r.Terms[0]
	if a.Qualifier != '-' || a.Name != "a" || a.Arg != "mail.example.com" || a.Prefix4 != 24 || a.Prefix6 != 64 {
		t.Errorf("a term = %+v", a)
	}
	if r.Terms[1].Qualifier != '~' || r.Terms[1].Name != "mx" {
		t.Errorf("mx term = %+v", r.Terms[1])
	}
	if p, ok := r.Terms[2].Prefix(); !ok || p.String() != "2001:db8::/48" {
		t.Errorf("ip6 prefix = %v", p)
	}
	if r.Redirect == nil || r.Redirect.Arg != "_spf.example.com" || !r.Redirect.Counts() {
		t.Errorf("redirect = %+v", r.Redirect)
	}
	// A '/' inside a macro is a delimiter, not a CIDR.
	r, err = Parse("v=spf1 a:%{d/}.example.com/24")
	if err != nil || r.Terms[0].Prefix4 != 24 || r.Terms[0].Arg != "%{d/}.example.com" {
		t.Errorf("macro with '/' delimiter: %+v %v", r, err)
	}
}

func audit(t *testing.T, f *resolver.Fake, domain string) *Result {
	t.Helper()
	return Audit(context.Background(), f, domain)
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

func TestAuditHealthy(t *testing.T) {
	f := resolver.NewFake().
		TXT("example.com", "v=spf1 mx include:_spf.provider.net -all").
		TXT("example.com", "google-site-verification=xyz").
		MX("example.com", 10, "mx.example.com").
		TXT("_spf.provider.net", "v=spf1 ip4:198.51.100.0/24 include:_s2.provider.net ~all").
		TXT("_s2.provider.net", "v=spf1 ip6:2001:db8::/32 ~all")
	r := audit(t, f, "example.com")
	if st := finding.Status(r.Findings); st != finding.OK {
		t.Fatalf("status %s, findings:%s", st, dump(r.Findings))
	}
	if r.Lookups != 3 || r.VoidLookups != 0 || r.All != "-all" {
		t.Errorf("lookups=%d void=%d all=%q", r.Lookups, r.VoidLookups, r.All)
	}
	if len(r.Tree.Children) != 1 || len(r.Tree.Children[0].Children) != 1 || r.Tree.Children[0].Lookups != 1 {
		t.Errorf("tree = %+v", r.Tree)
	}
}

func TestAuditTooManyLookups(t *testing.T) {
	f := resolver.NewFake()
	var incs []string
	for i := 0; i < 6; i++ {
		d := fmt.Sprintf("p%d.example.net", i)
		incs = append(incs, "include:"+d)
		f.TXT(d, "v=spf1 a:x.example.net ~all")
	}
	f.Addr("x.example.net", "192.0.2.1")
	f.TXT("example.com", "v=spf1 "+strings.Join(incs, " ")+" -all")
	r := audit(t, f, "example.com")
	if r.Lookups != 12 || !has(r.Findings, finding.Critical, "exceed the limit of 10") {
		t.Fatalf("lookups=%d findings:%s", r.Lookups, dump(r.Findings))
	}
}

func TestAuditNearLimit(t *testing.T) {
	f := resolver.NewFake().
		TXT("example.com", "v=spf1 a a a a a a a a a -all").
		Addr("example.com", "192.0.2.1")
	r := audit(t, f, "example.com")
	if r.Lookups != 9 || !has(r.Findings, finding.Warning, "9 of 10") {
		t.Fatalf("lookups=%d findings:%s", r.Lookups, dump(r.Findings))
	}
}

func TestAuditVoidLookups(t *testing.T) {
	f := resolver.NewFake().
		TXT("example.com", "v=spf1 a:gone1.example.com mx:gone2.example.com a:gone3.example.com -all")
	r := audit(t, f, "example.com")
	if r.VoidLookups != 3 || !has(r.Findings, finding.Critical, "void lookups exceed") {
		t.Fatalf("void=%d findings:%s", r.VoidLookups, dump(r.Findings))
	}
}

func TestAuditPermErrors(t *testing.T) {
	cases := map[string]struct {
		setup func(*resolver.Fake)
		want  string
	}{
		"multiple records": {func(f *resolver.Fake) {
			f.TXT("example.com", "v=spf1 -all").TXT("example.com", "v=spf1 mx -all")
		}, "2 SPF records"},
		"syntax": {func(f *resolver.Fake) { f.TXT("example.com", "v=spf1 ip4:300.1.1.1 -all") }, "syntax error"},
		"include without record": {func(f *resolver.Fake) {
			f.TXT("example.com", "v=spf1 include:gone.example.net -all")
		}, "has no SPF record"},
		"include loop": {func(f *resolver.Fake) {
			f.TXT("example.com", "v=spf1 include:a.example.net -all").
				TXT("a.example.net", "v=spf1 include:example.com -all")
		}, "include loop: example.com -> a.example.net -> example.com"},
		"broken include": {func(f *resolver.Fake) {
			f.TXT("example.com", "v=spf1 include:a.example.net -all").
				TXT("a.example.net", "v=spf1 bogus -all")
		}, "unknown mechanism"},
		"too many MX": {func(f *resolver.Fake) {
			f.TXT("example.com", "v=spf1 mx -all")
			for i := 0; i < 11; i++ {
				f.MX("example.com", uint16(i), fmt.Sprintf("mx%d.example.com", i))
			}
		}, "11 MX records"},
		"plus all": {func(f *resolver.Fake) { f.TXT("example.com", "v=spf1 +all") }, "every host on the Internet"},
		"ip4 any":  {func(f *resolver.Fake) { f.TXT("example.com", "v=spf1 ip4:0.0.0.0/0 -all") }, "every IP4 address"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := resolver.NewFake()
			c.setup(f)
			r := audit(t, f, "example.com")
			if !has(r.Findings, finding.Critical, c.want) {
				t.Fatalf("want critical %q, got:%s", c.want, dump(r.Findings))
			}
		})
	}
}

func TestAuditRunaway(t *testing.T) {
	// A long include chain must stop well before the walk budget is spent.
	f := resolver.NewFake()
	for i := 0; i < 100; i++ {
		f.TXT(fmt.Sprintf("l%d.example.net", i), fmt.Sprintf("v=spf1 include:l%d.example.net -all", i+1))
	}
	f.TXT("example.com", "v=spf1 include:l0.example.net -all")
	r := audit(t, f, "example.com")
	if !r.Truncated || !has(r.Findings, finding.Critical, "walk stopped") {
		t.Fatalf("truncated=%t findings:%s", r.Truncated, dump(r.Findings))
	}
	if n := len(f.Calls); n > walkBudget+5 {
		t.Errorf("%d lookups sent", n)
	}
}

func TestAuditWarnings(t *testing.T) {
	cases := map[string]struct {
		rec  string
		sev  finding.Severity
		want string
	}{
		"neutral":       {"v=spf1 mx ?all", finding.Warning, "\"?all\""},
		"no all":        {"v=spf1 mx", finding.Warning, "no \"all\" term"},
		"ptr":           {"v=spf1 ptr -all", finding.Warning, "deprecated"},
		"after all":     {"v=spf1 -all mx", finding.Warning, "never evaluated"},
		"redirect+all":  {"v=spf1 -all redirect=_spf.example.com", finding.Warning, "is ignored"},
		"broad":         {"v=spf1 ip4:10.0.0.0/8 -all", finding.Warning, "very broad"},
		"private":       {"v=spf1 ip4:192.168.1.0/24 -all", finding.Info, "private"},
		"macro include": {"v=spf1 include:%{d}.spf.example.net -all", finding.Info, "cannot be followed"},
		"softfail ok":   {"v=spf1 mx ~all", finding.OK, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := resolver.NewFake().TXT("example.com", c.rec).MX("example.com", 10, "mx.example.com").
				TXT("_spf.example.com", "v=spf1 -all")
			r := audit(t, f, "example.com")
			if c.sev == finding.OK {
				if st := finding.Status(r.Findings); st != finding.OK {
					t.Fatalf("status %s:%s", st, dump(r.Findings))
				}
				return
			}
			if !has(r.Findings, c.sev, c.want) {
				t.Fatalf("want %s %q, got:%s", c.sev, c.want, dump(r.Findings))
			}
		})
	}
}

func TestAuditRedirectAll(t *testing.T) {
	f := resolver.NewFake().
		TXT("example.com", "v=spf1 redirect=_spf.example.net").
		TXT("_spf.example.net", "v=spf1 ip4:192.0.2.0/24 -all")
	r := audit(t, f, "example.com")
	if r.All != "-all" || r.Lookups != 1 || finding.Status(r.Findings) != finding.OK {
		t.Fatalf("all=%q lookups=%d:%s", r.All, r.Lookups, dump(r.Findings))
	}
	// A redirect to a domain without SPF is a permerror, without a
	// misleading "no all" warning on top.
	f = resolver.NewFake().TXT("example.com", "v=spf1 redirect=_spf.example.net")
	r = audit(t, f, "example.com")
	if !has(r.Findings, finding.Critical, "redirect:_spf.example.net has no SPF record") || has(r.Findings, finding.Warning, "no \"all\"") {
		t.Fatalf("findings:%s", dump(r.Findings))
	}
}

func TestAuditMissingAndTempError(t *testing.T) {
	f := resolver.NewFake().TXT("example.com", "something else")
	r := audit(t, f, "example.com")
	if !has(r.Findings, finding.Warning, "no SPF record") {
		t.Fatalf("findings:%s", dump(r.Findings))
	}
	f = resolver.NewFake().Fail("example.com", dnswire.TypeTXT, errors.New("SERVFAIL"))
	r = audit(t, f, "example.com")
	if finding.Status(r.Findings) != finding.Unknown {
		t.Fatalf("findings:%s", dump(r.Findings))
	}
	f = resolver.NewFake().TXT("example.com", "v=spf1 include:x.example.net -all").
		Fail("x.example.net", dnswire.TypeTXT, errors.New("timeout"))
	r = audit(t, f, "example.com")
	if !has(r.Findings, finding.Unknown, "temperror") {
		t.Fatalf("findings:%s", dump(r.Findings))
	}
}

func TestAuditSplitStrings(t *testing.T) {
	// Long records are split into several character-strings, which are
	// concatenated without spaces (RFC 7208 3.3).
	f := resolver.NewFake().TXT("example.com", "v=spf1 ip4:192.0.2.0/24 ", "ip4:198.51.100.0/24 -all")
	r := audit(t, f, "example.com")
	if r.All != "-all" || finding.Status(r.Findings) != finding.OK {
		t.Fatalf("all=%q:%s", r.All, dump(r.Findings))
	}
}
