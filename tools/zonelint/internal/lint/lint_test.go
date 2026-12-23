package lint

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/dnsname"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/zone"
)

var now = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// header is a clean zone apex; tests append records to it.
const header = `$TTL 1h
@ SOA ns1 hostmaster 2026122301 3h 15m 2w 1h
  NS ns1
  NS ns2
ns1 A 192.0.2.1
ns2 A 192.0.2.2
`

type zf struct{ origin, src string }

func run(t *testing.T, cfg Config, files ...zf) []*Report {
	t.Helper()
	var ins []*Input
	for i, f := range files {
		o := dnsname.MustParse(f.origin)
		name := fmt.Sprintf("z%d.zone", i)
		ins = append(ins, &Input{Path: name, Origin: o, Res: zone.ParseString(name, f.src, zone.Options{Origin: o})})
	}
	if cfg.Now.IsZero() {
		cfg.Now = now
	}
	return Lint(ins, cfg)
}

func one(t *testing.T, src string) *Report {
	t.Helper()
	return run(t, Config{}, zf{"example.com.", src})[0]
}

func find(r *Report, check string) []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.Check == check {
			out = append(out, f)
		}
	}
	return out
}

func expect(t *testing.T, r *Report, check string, sev Severity, line int, substr string) {
	t.Helper()
	for _, f := range find(r, check) {
		if f.Severity == sev && (line == 0 || f.Line == line) && strings.Contains(f.Message, substr) {
			return
		}
	}
	t.Errorf("no %s %s finding at line %d containing %q; findings:\n%s", sev, check, line, substr, dump(r))
}

func none(t *testing.T, r *Report, check string) {
	t.Helper()
	if fs := find(r, check); len(fs) > 0 {
		t.Errorf("unexpected %s findings:\n%s", check, dump(r))
	}
}

func dump(r *Report) string {
	var b strings.Builder
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "  %s %s:%d %s %s\n", f.Severity, f.File, f.Line, f.Check, f.Message)
	}
	return b.String()
}

func TestCleanZone(t *testing.T) {
	r := one(t, header+`
@ MX 10 mail
@ TXT "v=spf1 mx -all"
_dmarc TXT "v=DMARC1; p=reject"
mail A 192.0.2.10
mail AAAA 2001:db8::10
www CNAME web
web A 192.0.2.20
* A 192.0.2.30
_sip._tcp SRV 10 5 5060 mail
@ CAA 0 issue "letsencrypt.org"
sub NS ns1.sub
sub NS ns.example.net.
ns1.sub A 192.0.2.53
ext CNAME www.example.net.
`)
	if r.Status != OK || len(r.Findings) != 0 {
		t.Fatalf("clean zone has findings:\n%s", dump(r))
	}
	if r.Serial == nil || *r.Serial != 2026122301 {
		t.Fatal("serial")
	}
}

func TestSyntaxIsCritical(t *testing.T) {
	r := one(t, header+"bad A 1.2.3\n")
	expect(t, r, "syntax", Critical, 7, "invalid address")
	if ExitCode(r.Status) != 2 {
		t.Fatal("exit code")
	}
}

func TestSOAAndNS(t *testing.T) {
	r := one(t, "$TTL 1h\n@ SOA ns1 me@example.com. 2026122301 600 900 86400 2d\n  NS ns1\nns1 A 192.0.2.1\n")
	expect(t, r, "soa-timers", Warning, 2, "refresh 10m is below 20m")
	expect(t, r, "soa-timers", Warning, 2, "retry 15m is not shorter")
	expect(t, r, "soa-timers", Warning, 2, "expire 1d")
	expect(t, r, "soa-timers", Warning, 2, "minimum (negative caching TTL) 2d")
	expect(t, r, "soa-rname", Warning, 2, "'@'")
	expect(t, r, "ns", Warning, 3, "only one name server")

	r = one(t, "$TTL 1h\nwww A 192.0.2.1\n")
	expect(t, r, "soa", Critical, 0, "no SOA")
	expect(t, r, "ns", Critical, 0, "no NS")

	r = one(t, header+"@ SOA ns1 hm 2 3h 15m 2w 1h\nsub SOA ns1 hm 1 3h 15m 2w 1h\n")
	expect(t, r, "soa", Critical, 7, "more than one SOA")
	expect(t, r, "soa", Critical, 8, "below the apex")

	r = one(t, "$TTL 1h\n@ SOA ns1 hm 2026133101 3h 15m 2w 1h\n NS ns1\n NS ns2\nns1 A 192.0.2.1\nns2 A 192.0.2.2\n")
	expect(t, r, "soa-serial", Info, 2, "not a valid date")
	r = one(t, "$TTL 1h\n@ SOA ns1 hm 2027060101 3h 15m 2w 1h\n NS ns1\n NS ns2\nns1 A 192.0.2.1\nns2 A 192.0.2.2\n")
	expect(t, r, "soa-serial", Info, 2, "in the future")
	if r.Status != OK {
		t.Fatal("info only should be OK")
	}
}

func TestCNAME(t *testing.T) {
	r := one(t, header+`@ CNAME other.example.net.
www CNAME a
www TXT "x"
two CNAME a
two CNAME b
a A 192.0.2.3
b A 192.0.2.4
l1 CNAME l2
l2 CNAME l3
l3 CNAME l1
signed CNAME a
signed RRSIG CNAME 8 3 3600 20270101000000 20261201000000 1 example.com. AAAA
`)
	expect(t, r, "cname", Critical, 7, "zone apex")
	expect(t, r, "cname", Critical, 8, "next to other data")
	expect(t, r, "cname", Critical, 11, "several CNAME")
	expect(t, r, "cname", Critical, 14, "CNAME loop")
	if n := len(find(r, "cname")); n != 4 {
		t.Fatalf("cname findings = %d (loop reported once, RRSIG allowed):\n%s", n, dump(r))
	}
}

func TestDelegationsAndGlue(t *testing.T) {
	r := one(t, header+`
a NS ns.a
a NS ns.b
ns.a A 192.0.2.50
b NS ns.b
c NS ns.c
c NS other
c TXT "occluded at cut"
stale.c A 192.0.2.99
deep.c MX 10 x
d NS gone
d NS noaddr
noaddr TXT "x"
e NS alias
alias CNAME ns1
@ NS ns.c
`)
	noneMsg(t, r, "glue-missing", "ns.a.")
	expect(t, r, "glue-missing", Critical, 9, "delegation of a.example.com.")
	expect(t, r, "glue-missing", Critical, 11, "delegation of b.example.com.")
	expect(t, r, "ns-target", Critical, 13, "other.example.com. does not exist")
	expect(t, r, "glue-missing", Critical, 12, "ns.c.example.com.")
	expect(t, r, "glue-missing", Critical, 22, "apex NS")
	expect(t, r, "occluded", Warning, 14, "at the delegation point")
	expect(t, r, "occluded", Warning, 16, "below the delegation point")
	expect(t, r, "glue-unused", Warning, 15, "stale glue")
	expect(t, r, "ns-target", Critical, 17, "does not exist")
	expect(t, r, "ns-target", Critical, 18, "no A/AAAA")
	expect(t, r, "target-cname", Warning, 20, "is a CNAME")
	// Occluded records are not checked as targets.
	noneMsg(t, r, "target-missing", "x.example.com.")
}

func noneMsg(t *testing.T, r *Report, check, substr string) {
	t.Helper()
	for _, f := range find(r, check) {
		if strings.Contains(f.Message, substr) {
			t.Errorf("unexpected %s finding %q", check, f.Message)
		}
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestDNAMEOccludes(t *testing.T) {
	r := one(t, header+"old DNAME new.example.net.\nx.old A 192.0.2.5\n")
	expect(t, r, "occluded", Warning, 8, "DNAME")
}

func TestTargets(t *testing.T) {
	r := one(t, header+`@ MX 10 192.0.2.25
@ MX 20 mail.example.com.example.com.
@ MX 30 nomail
nomail TXT "no address"
www CNAME shop.example.net
old CNAME gone
_x._tcp SRV 1 1 80 svc
svc CNAME ns1
_y._tcp SRV 1 1 80 .
h HTTPS 1 nothere
h2 HTTPS 1 . alpn=h2
foo PTR missing
wild CNAME q.w
*.w A 192.0.2.40
wc MX 10 [2001:db8::1]
nomx MX 0 .
nomx MX 10 mail2
mail2 A 192.0.2.60
badnull MX 5 .
`)
	expect(t, r, "target-ip", Critical, 7, "192.0.2.25")
	expect(t, r, "missing-dot", Warning, 8, "origin twice")
	expect(t, r, "target-no-address", Warning, 9, "nomail")
	expect(t, r, "missing-dot", Warning, 11, "did you mean shop.example.net.?")
	expect(t, r, "target-missing", Warning, 12, "gone.example.com.")
	expect(t, r, "target-cname", Warning, 13, "svc.example.com.")
	expect(t, r, "target-missing", Warning, 16, "nothere")
	expect(t, r, "target-missing", Warning, 18, "missing.example.com.")
	expect(t, r, "target-ip", Critical, 21, "2001:db8::1")
	expect(t, r, "null-mx", Warning, 22, "mixed with 1 other")
	expect(t, r, "null-mx", Warning, 25, "preference 5")
	if fs := find(r, "target-missing"); len(fs) != 3 {
		t.Fatalf("wildcard and root targets must not be reported:\n%s", dump(r))
	}
}

func TestRecordsChecks(t *testing.T) {
	r := one(t, header+`web A 192.0.2.1
web 300 A 192.0.2.2
dup A 192.0.2.3
dup A 192.0.2.3
big 99999999 A 192.0.2.4
zero 0 TXT "x"
@ TXT "v=spf1 -all"
@ TXT "v=spf1 mx -all"
@ SPF "v=spf1 -all"
_dmarc TXT "v=DMARC1; p=none"
_dmarc TXT "v=DMARC1; p=reject"
caa CAA 128 tbs "x"
caa CAA 0 is-sue "x"
caa CAA 0 issue "ok"
srv SRV 1 1 1 ns1
under_score A 192.0.2.9
`)
	expect(t, r, "ttl-mismatch", Warning, 8, "3600, 300")
	expect(t, r, "duplicate", Info, 10, "duplicate A")
	expect(t, r, "ttl-range", Warning, 11, "exceeds 1w")
	expect(t, r, "ttl-range", Info, 12, "TTL 0")
	expect(t, r, "txt-policy", Critical, 14, "2 SPF policies")
	expect(t, r, "txt-policy", Info, 15, "deprecated")
	expect(t, r, "txt-policy", Critical, 17, "2 DMARC")
	expect(t, r, "caa", Warning, 18, "critical flag")
	expect(t, r, "caa", Warning, 19, "invalid")
	expect(t, r, "srv-name", Info, 21, "_service._proto")
	expect(t, r, "hostname", Warning, 22, "under_score")
}

func TestImplicitTTLAndClasses(t *testing.T) {
	r := one(t, "@ SOA ns1 hm 2026122301 3h 15m 2w 1h\n NS ns1\n NS ns2\nns1 A 192.0.2.1\nns2 A 192.0.2.2\n")
	expect(t, r, "no-default-ttl", Info, 1, "5 record(s)")
	r = one(t, header+"x CH TXT \"y\"\n")
	expect(t, r, "class", Critical, 0, "CH, IN")
}

func TestOutOfZone(t *testing.T) {
	r := one(t, header+"www.example.org. A 192.0.2.1\n")
	expect(t, r, "out-of-zone", Warning, 7, "outside the zone")
}

func TestSuppression(t *testing.T) {
	r := one(t, header+"; zonelint:disable=ttl-range\nbig 99999999 A 192.0.2.4\nold CNAME gone ; zonelint:ignore=target-missing\nold2 CNAME gone2\n")
	none(t, r, "ttl-range")
	if fs := find(r, "target-missing"); len(fs) != 1 || fs[0].Line != 10 {
		t.Fatalf("ignore comment: %s", dump(r))
	}
	r = run(t, Config{Disabled: map[string]bool{"target-missing": true}}, zf{"example.com.", header + "old CNAME gone\n"})[0]
	none(t, r, "target-missing")
	// Syntax errors cannot be suppressed.
	r = one(t, header+"; zonelint:disable=syntax\nx A nope\n")
	expect(t, r, "syntax", Critical, 8, "invalid address")
}

const ksk = `AQOeiiR0GOMYkDshWoSKz9Xz fwJr1AYtsmx3TGkJaNXVbfi/ 2pHm822aJ5iI9BMzNXxeYCmZ DRD99WYwYqUSdjMmmAphXdvx egXd/M5+X7OrzKBaMbCVdFLU Uh6DhweJBjEVv5f2wwjM9Xzc nOf+EPbtG9DMBmADjFDc2w/r ljwvFw==`

func TestDNSSECSignatures(t *testing.T) {
	sig := func(owner, typ, exp, inc string) string {
		return fmt.Sprintf("%s RRSIG %s 5 2 3600 %s %s 60485 example.com. AAAA\n", owner, typ, exp, inc)
	}
	src := header + "@ DNSKEY 256 3 5 ( " + ksk + " )\n" +
		sig("@", "SOA", "20261220000000", "20261101000000") + // expired
		sig("@", "NS", "20261225000000", "20261201000000") + // expires in 2 days
		sig("@", "DNSKEY", "20270201000000", "20261224000000") + // not yet valid
		sig("ns1", "A", "20270201000000", "20261201000000") +
		"sub NS ns.example.net.\nsub DS 1 8 2 " + strings.Repeat("00", 32) + "\nnods NS ns.example.net.\n" +
		"@ DS 1 8 2 " + strings.Repeat("00", 32) + "\nnotcut DS 1 8 2 " + strings.Repeat("00", 32) + "\nk.x DNSKEY 256 3 5 " + ksk + "\n"
	r := run(t, Config{SigWarn: 7 * 24 * time.Hour}, zf{"example.com.", src})[0]
	expect(t, r, "rrsig-time", Critical, 0, "1 RRSIG(s) expired (first: covering SOA")
	expect(t, r, "rrsig-time", Critical, 0, "not yet valid (first: covering DNSKEY")
	expect(t, r, "rrsig-time", Warning, 0, "expire within 1w")
	expect(t, r, "rrsig-missing", Warning, 0, "without RRSIG")
	expect(t, r, "insecure-delegation", Info, 0, "nods.example.com.")
	expect(t, r, "dnssec-placement", Critical, 0, "at the zone apex")
	expect(t, r, "dnssec-placement", Critical, 0, "not a delegation point")
	expect(t, r, "dnssec-placement", Warning, 0, "outside the zone apex")
	if !r.Signed {
		t.Fatal("signed flag")
	}
	// The DS at the delegation is fine and not reported as unsigned data.
	for _, f := range find(r, "rrsig-missing") {
		if strings.Contains(f.Message, "NS,") && f.Line == 14 {
			t.Fatalf("delegation NS must not need RRSIG: %s", dump(r))
		}
	}
}

func TestSerialArithmetic(t *testing.T) {
	cases := []struct {
		a, b uint32
		less bool
	}{{1, 2, true}, {2, 1, false}, {0xffffffff, 0, true}, {0, 0xffffffff, false}, {5, 5, false}, {0, 1 << 30, true}}
	for _, c := range cases {
		if serialLess(c.a, c.b) != c.less {
			t.Errorf("serialLess(%d, %d) != %v", c.a, c.b, c.less)
		}
	}
}

func TestSerialAgainstPrevious(t *testing.T) {
	o := dnsname.MustParse("example.com.")
	mk := func(serial, extra string) *zone.Result {
		src := strings.Replace(header, "2026122301", serial, 1) + extra
		return zone.ParseString("z.zone", src, zone.Options{Origin: o})
	}
	cases := []struct {
		prevSerial, prevExtra, curSerial, curExtra string
		sev                                        Severity
		msg                                        string
	}{
		{"2026122301", "", "2026122301", "www A 192.0.2.9\n", Critical, "still 2026122301"},
		{"2026122302", "", "2026122301", "", Critical, "went backwards"},
		{"10", "", "2147483658", "", Critical, "exactly 2^31"},
		{"4294967295", "", "5", "www A 192.0.2.9\n", OK, ""}, // wrap-around is an increment
		{"2026122301", "", "2026122302", "www A 192.0.2.9\n", OK, ""},
		{"2026122301", "", "2026122302", "", Info, "without content change"},
		{"2026122301", "", "2026122301", "", OK, ""},
	}
	for i, c := range cases {
		in := &Input{Path: "z.zone", Origin: o, Res: mk(c.curSerial, c.curExtra), Prev: mk(c.prevSerial, c.prevExtra)}
		r := Lint([]*Input{in}, Config{Now: now})[0]
		fs := find(r, "serial")
		if c.sev == OK {
			if len(fs) != 0 {
				t.Errorf("case %d: unexpected %v", i, fs)
			}
			continue
		}
		if len(fs) != 1 || fs[0].Severity != c.sev || !strings.Contains(fs[0].Message, c.msg) {
			t.Errorf("case %d: got %v", i, fs)
		}
	}
	// SOA timer edits count as content.
	in := &Input{Path: "z.zone", Origin: o, Res: zone.ParseString("z", strings.Replace(header, "2w", "3w", 1), zone.Options{Origin: o}), Prev: mk("2026122301", "")}
	if fs := find(Lint([]*Input{in}, Config{Now: now})[0], "serial"); len(fs) != 1 || fs[0].Severity != Critical {
		t.Fatalf("SOA timer change: %v", fs)
	}
	in = &Input{Path: "z.zone", Origin: o, Res: mk("1", ""), PrevNote: "file not present in HEAD"}
	expect(t, Lint([]*Input{in}, Config{Now: now})[0], "serial", Info, 0, "not present")
	in = &Input{Path: "z.zone", Origin: o, Res: mk("1", ""), PrevErr: fmt.Errorf("git: boom")}
	r := Lint([]*Input{in}, Config{Now: now})[0]
	expect(t, r, "serial", Unknown, 0, "boom")
	if ExitCode(r.Status) != 3 {
		t.Fatal("unknown exit code")
	}
}

func TestCrossZoneDelegation(t *testing.T) {
	parent := header + `sub NS ns1.sub
sub NS ns2.sub
sub NS ns.example.net.
ns1.sub A 192.0.2.53
ns2.sub A 192.0.2.54
sub DS 60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118
sub DS 60485 5 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A
sub DS 11111 8 2 ` + strings.Repeat("ab", 32) + `
`
	child := `$TTL 1h
@ SOA ns1 hm 1 3h 15m 2w 1h
  NS ns1
  NS ns2
  NS ns3
ns1 A 192.0.2.53
ns2 A 192.0.2.99
@ DNSKEY 256 3 5 ( ` + ksk + ` )
`
	// RFC 4034 5.4 / RFC 4509 2.3 test vectors use the owner
	// dskey.example.com; build the child under that name.
	parent = strings.ReplaceAll(parent, "sub", "dskey")
	rs := run(t, Config{}, zf{"example.com.", parent}, zf{"dskey.example.com.", child})
	p := rs[0]
	expect(t, p, "delegation-mismatch", Warning, 7, "only in the parent: ns.example.net.")
	expect(t, p, "delegation-mismatch", Warning, 7, "only in the child (z1.zone): ns3.dskey.example.com.")
	expect(t, p, "glue-mismatch", Warning, 11, "192.0.2.54")
	if fs := find(p, "ds-mismatch"); len(fs) != 1 || fs[0].Severity != Warning || !strings.Contains(fs[0].Message, "11111") {
		t.Fatalf("only the bogus DS must be reported (SHA-1 and SHA-256 vectors match):\n%s", dump(p))
	}

	// No DS matches -> critical; child unsigned -> critical.
	onlyBad := strings.Split(parent, "dskey DS 60485")[0] + "dskey DS 11111 8 2 " + strings.Repeat("ab", 32) + "\n"
	rs = run(t, Config{}, zf{"example.com.", onlyBad}, zf{"dskey.example.com.", child})
	expect(t, rs[0], "ds-mismatch", Critical, 0, "chain of trust is broken")
	rs = run(t, Config{}, zf{"example.com.", parent}, zf{"dskey.example.com.", strings.Split(child, "@ DNSKEY")[0]})
	expect(t, rs[0], "ds-mismatch", Critical, 0, "has no DNSKEY")
}

func TestReverseConsistency(t *testing.T) {
	fwd := header + `web A 192.0.2.20
nopt A 192.0.2.21
v6 AAAA 2001:db8::1
*.wc A 192.0.2.99
cls A 192.0.2.130
`
	rev := `$TTL 1h
@ SOA ns1.example.com. hm 1 3h 15m 2w 1h
  NS ns1.example.com.
  NS ns2.example.com.
1 PTR ns1.example.com.
2 PTR ns2.example.com.
20 PTR web.example.com.
77 PTR nothere.example.com.
78 PTR ns1.example.com.
79 PTR elsewhere.example.org.
128/26 NS ns1.example.com.
128/26 NS ns2.example.com.
130 CNAME 130.128/26
`
	rev6 := `$TTL 1h
@ SOA ns1.example.com. hm 1 3h 15m 2w 1h
  NS ns1.example.com.
  NS ns2.example.com.
1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0 PTR v6.example.com.
`
	classless := `$TTL 1h
@ SOA ns1.example.com. hm 1 3h 15m 2w 1h
  NS ns1.example.com.
  NS ns2.example.com.
130 PTR cls.example.com.
`
	rs := run(t, Config{}, zf{"example.com.", fwd}, zf{"2.0.192.in-addr.arpa.", rev},
		zf{"8.b.d.0.1.0.0.2.ip6.arpa.", rev6}, zf{"128/26.2.0.192.in-addr.arpa.", classless})
	f, r := rs[0], rs[1]
	expect(t, f, "ptr-missing", Warning, 8, "192.0.2.21")
	if fs := find(f, "ptr-missing"); len(fs) != 1 {
		t.Fatalf("v6, wildcard and RFC 2317 addresses must be satisfied:\n%s", dump(f))
	}
	expect(t, r, "ptr-mismatch", Warning, 8, "does not exist")
	expect(t, r, "ptr-mismatch", Warning, 9, "no A/AAAA record with that address")
	if fs := find(r, "ptr-mismatch"); len(fs) != 2 {
		t.Fatalf("out-of-zone PTR targets are not judged:\n%s", dump(r))
	}
	none(t, rs[2], "ptr-mismatch")
	none(t, rs[3], "ptr-mismatch")
}

func TestReverseName(t *testing.T) {
	a := mustAddr("2001:db8::1")
	n := ReverseName(a)
	if !strings.HasPrefix(n.String(), "1.0.0.0.") || !strings.HasSuffix(n.String(), "8.b.d.0.1.0.0.2.ip6.arpa.") {
		t.Fatalf("ReverseName = %s", n)
	}
	back, ok := addrFromReverse(n)
	if !ok || back != a {
		t.Fatalf("round trip: %v %v", back, ok)
	}
	if ReverseName(mustAddr("192.0.2.1")).String() != "1.2.0.192.in-addr.arpa." {
		t.Fatal("v4 reverse name")
	}
	if _, ok := addrFromReverse(dnsname.MustParse("01.2.0.192.in-addr.arpa.")); ok {
		t.Fatal("leading zero accepted")
	}
}
