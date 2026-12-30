package zone

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnsname"
)

var origin = dnsname.MustParse("example.com.")

func parse(t *testing.T, src string) *Result {
	t.Helper()
	return ParseString("test.zone", src, Options{Origin: origin})
}

func mustClean(t *testing.T, r *Result) {
	t.Helper()
	if len(r.Errors) > 0 || r.FatalErr != nil {
		t.Fatalf("unexpected errors: %v %v", r.Errors, r.FatalErr)
	}
}

func TestBasicRecords(t *testing.T) {
	r := parse(t, `$TTL 1h
@ IN SOA ns1 hostmaster ( 2026122301 ; serial
        3h 15m 2w 1h )
  IN NS ns1
  NS ns2.example.net.
ns1 300 IN A 192.0.2.1
ns1 IN 300 AAAA 2001:db8::1
www CNAME @
@ MX 10 mail
_sip._tcp SRV 10 60 5060 sip
txt TXT "a b" plain "esc\"aped" "\065"
caa CAA 0 issue "letsencrypt.org"
h HTTPS 1 . alpn=h2
x TYPE65280 \# 3 abcdef
`)
	mustClean(t, r)
	if len(r.Records) != 12 {
		t.Fatalf("records = %d", len(r.Records))
	}
	soa := r.Records[0].Data.(SOAData)
	if soa.Serial != 2026122301 || soa.Refresh != 10800 || soa.Retry != 900 || soa.Expire != 1209600 || soa.Minimum != 3600 {
		t.Fatalf("SOA = %+v", soa)
	}
	if soa.MName.Name.String() != "ns1.example.com." || !soa.MName.Rel {
		t.Fatalf("MNAME = %+v", soa.MName)
	}
	if r.Records[1].Owner.String() != "example.com." || r.Records[1].TTL != 3600 {
		t.Fatalf("blank owner: %v", r.Records[1])
	}
	if r.Records[3].TTL != 300 || r.Records[3].TTLSource != TTLExplicit {
		t.Fatal("explicit TTL")
	}
	if r.Records[4].Type != TypeAAAA || r.Records[4].TTL != 300 {
		t.Fatal("class before TTL")
	}
	txt := r.Records[8].Data.(TXTData)
	if strings.Join(txt.Strings, "|") != `a b|plain|esc"aped|A` {
		t.Fatalf("TXT = %q", txt.Strings)
	}
	if !r.Records[11].Generic || r.Records[11].Type != 65280 {
		t.Fatal("RFC 3597 record")
	}
	if r.Records[10].Data.(SVCBData).Target.Name.IsRoot() != true {
		t.Fatal("HTTPS target")
	}
	if r.Records[0].Line != 2 || r.Records[2].Line != 5 {
		t.Fatalf("lines: %d %d", r.Records[0].Line, r.Records[2].Line)
	}
}

func TestTTLRules(t *testing.T) {
	// BIND semantics: no $TTL -> SOA uses its MINIMUM, later records the
	// previous TTL.
	r := parse(t, `@ SOA ns1 hm 1 3600 900 1209600 600
  NS ns1
ns1 7200 A 192.0.2.1
www A 192.0.2.2
`)
	mustClean(t, r)
	if r.Records[0].TTL != 600 || r.Records[0].TTLSource != TTLSOAMin {
		t.Fatalf("SOA TTL %+v", r.Records[0])
	}
	if r.Records[1].TTL != 600 || r.Records[1].TTLSource != TTLPrevious {
		t.Fatalf("NS TTL %+v", r.Records[1])
	}
	if r.Records[3].TTL != 7200 || r.Records[3].TTLSource != TTLPrevious {
		t.Fatalf("www TTL %+v", r.Records[3])
	}
	if r.HasDefaultTTL {
		t.Fatal("HasDefaultTTL")
	}
	r = parse(t, "www A 192.0.2.1\n")
	if len(r.Errors) != 1 || !strings.Contains(r.Errors[0].Msg, "no TTL") {
		t.Fatalf("errors = %v", r.Errors)
	}
}

func TestParseTTL(t *testing.T) {
	for in, want := range map[string]uint32{"0": 0, "300": 300, "1h": 3600, "1H30M": 5400, "1w2d": 777600, "2147483647": MaxTTL, "1h30": 3630} {
		got, err := ParseTTL(in)
		if err != nil || got != want {
			t.Errorf("ParseTTL(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "2147483648", "1x", "h", "99999999999w", "-1"} {
		if _, err := ParseTTL(in); err == nil {
			t.Errorf("ParseTTL(%q) should fail", in)
		}
	}
	if FormatTTL(93784) != "1d2h3m4s" || FormatTTL(0) != "0s" {
		t.Fatal("FormatTTL")
	}
}

func TestErrorsAreRecoveredAndLocated(t *testing.T) {
	r := parse(t, `$TTL 300
a A 192.0.2.300
b AAAA 192.0.2.1
c BOGUS x
d MX mail
e TXT "unterminated
f A 192.0.2.6
g TXT "`+strings.Repeat("x", 256)+`"
h ( A 192.0.2.8
i A 192.0.2.9
`)
	lines := map[int]bool{}
	for _, e := range r.Errors {
		lines[e.Line] = true
	}
	for _, l := range []int{2, 3, 4, 5, 6, 8, 9} {
		if !lines[l] {
			t.Errorf("no error reported on line %d: %v", l, r.Errors)
		}
	}
	// f survives the unterminated string on the line before.
	found := false
	for _, rr := range r.Records {
		found = found || rr.Owner.String() == "f.example.com."
	}
	if !found {
		t.Fatalf("record after an error lost: %v", r.Records)
	}
}

func TestOriginAndGenerate(t *testing.T) {
	r := parse(t, `$TTL 60
$ORIGIN sub
a A 192.0.2.1
$ORIGIN example.com.
$GENERATE 1-4/2 host-$ A 192.0.2.$
$GENERATE 10-11 ${0,3} PTR h${-9,2,x}.example.com.
$GENERATE 0-0 n${15,4,n} TXT "lit\$x"
`)
	mustClean(t, r)
	var got []string
	for _, rr := range r.Records {
		got = append(got, rr.Owner.String()+"="+strings.Join(rr.Fields, " "))
	}
	want := []string{
		"a.sub.example.com.=192.0.2.1",
		"host-1.example.com.=192.0.2.1", "host-3.example.com.=192.0.2.3",
		"010.example.com.=h01.example.com.", "011.example.com.=h02.example.com.",
		"nf.0.0.0.example.com.=lit$x",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
	for _, bad := range []string{"$GENERATE 5-1 a A 192.0.2.1", "$GENERATE 1-2 a${x} A 192.0.2.1", "$GENERATE 0-70000 a$ A 192.0.2.1"} {
		r := parse(t, "$TTL 60\n"+bad+"\n")
		if len(r.Errors) == 0 {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestInclude(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("hosts.inc", "www A 192.0.2.1\n")
	write("other.inc", "$ORIGIN deeper\nx A 192.0.2.2\n")
	write("loop.inc", "$INCLUDE loop.inc\n")
	main := write("main.zone", `$TTL 300
$INCLUDE hosts.inc
$INCLUDE other.inc sub.example.com.
after A 192.0.2.3
$INCLUDE missing.inc
$INCLUDE loop.inc
`)
	r := ParseFile(main, Options{Origin: origin})
	var owners []string
	for _, rr := range r.Records {
		owners = append(owners, rr.Owner.String())
	}
	if strings.Join(owners, " ") != "www.example.com. x.deeper.sub.example.com. after.example.com." {
		t.Fatalf("owners = %v", owners)
	}
	var msgs []string
	for _, e := range r.Errors {
		msgs = append(msgs, e.Msg)
	}
	all := strings.Join(msgs, "\n")
	if !strings.Contains(all, "missing.inc") || !strings.Contains(all, "loop") {
		t.Fatalf("errors = %s", all)
	}
	if len(r.Files) < 3 {
		t.Fatalf("files = %v", r.Files)
	}
	r = ParseFile(main, Options{Origin: origin, NoInclude: true})
	if len(r.Errors) != 4 || !strings.Contains(r.Errors[0].Msg, "refused") {
		t.Fatalf("--no-include: %v", r.Errors)
	}
}

func TestIgnoreAndDisableComments(t *testing.T) {
	r := parse(t, `$TTL 60
; zonelint:disable=ttl-range
www A 192.0.2.1 ; zonelint:ignore=hostname,ptr-missing
mx MX ( 10 ; zonelint:ignore=target-missing
   mail )
`)
	mustClean(t, r)
	if !r.Disabled["ttl-range"] {
		t.Fatal("disable comment")
	}
	if !r.Records[0].Ignore["hostname"] || !r.Records[0].Ignore["ptr-missing"] || !r.Records[1].Ignore["target-missing"] {
		t.Fatal("ignore comments")
	}
}

func TestMaxRecords(t *testing.T) {
	r := ParseString("x", "$TTL 1\n$GENERATE 1-100 h$ A 192.0.2.1\n", Options{Origin: origin, MaxRecords: 10})
	if r.FatalErr == nil || len(r.Records) != 10 {
		t.Fatalf("FatalErr=%v records=%d", r.FatalErr, len(r.Records))
	}
}

func TestDNSSECRecords(t *testing.T) {
	r := parse(t, `$TTL 60
@ DNSKEY 256 3 5 ( AQOeiiR0GOMYkDshWoSKz9Xz fwJr1AYtsmx3TGkJaNXVbfi/
   2pHm822aJ5iI9BMzNXxeYCmZ DRD99WYwYqUSdjMmmAphXdvx egXd/M5+X7OrzKBaMbCVdFLU
   Uh6DhweJBjEVv5f2wwjM9Xzc nOf+EPbtG9DMBmADjFDc2w/r ljwvFw== )
@ RRSIG A 8 2 60 20270101000000 20261201000000 60485 example.com. AAAA
@ RRSIG A 8 2 60 1798761600 1796083200 60485 example.com. AAAA
sub DS 60485 5 1 2BB183AF5F22588179A53B0A 98631FAD1A292118
`)
	mustClean(t, r)
	if kt := r.Records[0].Data.(DNSKEYData).KeyTag(); kt != 60485 {
		t.Fatalf("key tag = %d (RFC 4034 5.4 says 60485)", kt)
	}
	a, b := r.Records[1].Data.(RRSIGData), r.Records[2].Data.(RRSIGData)
	if a.Expiration != b.Expiration || a.Inception != b.Inception || a.Covered != TypeA {
		t.Fatalf("RRSIG times %+v %+v", a, b)
	}
	if len(r.Records[3].Data.(DSData).Digest) != 20 {
		t.Fatal("DS digest")
	}
}

func TestLexParenthesesAndBlankOwner(t *testing.T) {
	ls, errs := lex("a ( 1\n 2 ) ; c\n  b\n\tc\n\n")
	if len(errs) != 0 || len(ls) != 3 {
		t.Fatalf("lines=%+v errs=%v", ls, errs)
	}
	if ls[0].line != 1 || ls[0].lastLine != 2 || len(ls[0].tokens) != 3 || ls[0].leadingBlank {
		t.Fatalf("first: %+v", ls[0])
	}
	if !ls[1].leadingBlank || !ls[2].leadingBlank || ls[1].line != 3 {
		t.Fatalf("blank owners: %+v", ls[1:])
	}
	_, errs = lex("a ( b\n")
	if len(errs) != 1 {
		t.Fatalf("unbalanced: %v", errs)
	}
	_, errs = lex("a ) b\n")
	if len(errs) != 1 {
		t.Fatalf("unbalanced ): %v", errs)
	}
}
