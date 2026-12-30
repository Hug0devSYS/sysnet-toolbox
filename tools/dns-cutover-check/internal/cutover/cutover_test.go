package cutover

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/fakedns"
)

var t0 = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

const zoneName = "example.test."

// oldZone builds the zone as the current provider serves it.
func oldZone(signed bool) *fakedns.Zone {
	z := fakedns.NewZone(zoneName, 2026123001, signed).NS("ns1.old.test.", "ns2.old.test.")
	z.Addr(zoneName, "192.0.2.10").Addr("www."+zoneName, "192.0.2.10", "2001:db8::10")
	z.Add(
		dnswire.RR{Name: zoneName, Type: dnswire.TypeMX, TTL: 3600, Data: &dnswire.MX{Preference: 10, Host: "mx.example.test."}},
		dnswire.RR{Name: zoneName, Type: dnswire.TypeTXT, TTL: 3600, Data: &dnswire.TXT{Strings: []string{"v=spf1 mx", " -all"}}},
		dnswire.RR{Name: "blog." + zoneName, Type: dnswire.TypeCNAME, TTL: 300, Data: &dnswire.CNAME{Target: "ext.cdn.test."}},
		dnswire.RR{Name: "*.apps." + zoneName, Type: dnswire.TypeA, TTL: 300, Data: &dnswire.A{Addr: netip.MustParseAddr("192.0.2.20")}},
		dnswire.RR{Name: "_sip._tcp." + zoneName, Type: dnswire.TypeSRV, TTL: 3600, Data: &dnswire.SRV{Priority: 10, Weight: 5, Port: 5060, Target: "sip.example.test."}},
	)
	z.Addr("mx."+zoneName, "192.0.2.25").Addr("a.b."+zoneName, "192.0.2.30")
	child := fakedns.NewZone("sub."+zoneName, 1, false)
	z.Delegate(child, []string{"ns.sub." + zoneName}, map[string][]string{"ns.sub." + zoneName: {"192.0.2.53"}}, false)
	return z
}

// newZone is the same content with the new provider's apex NS.
func newZone(old *fakedns.Zone) *fakedns.Zone {
	z := old.Clone()
	z.Remove(zoneName, dnswire.TypeNS)
	z.NS("ns1.new.test.", "ns2.new.test.")
	return z
}

func entries() []Entry {
	return []Entry{
		{zoneName, dnswire.TypeSOA}, {zoneName, dnswire.TypeNS}, {zoneName, dnswire.TypeA}, {zoneName, dnswire.TypeMX},
		{zoneName, dnswire.TypeTXT}, {"www." + zoneName, dnswire.TypeA}, {"www." + zoneName, dnswire.TypeAAAA},
		{"blog." + zoneName, dnswire.TypeCNAME}, {"*.apps." + zoneName, dnswire.TypeA}, {"mx." + zoneName, dnswire.TypeA},
		{"a.b." + zoneName, dnswire.TypeA}, {"_sip._tcp." + zoneName, dnswire.TypeSRV},
		{"sub." + zoneName, dnswire.TypeNS}, {"ns.sub." + zoneName, dnswire.TypeA},
		{zoneName, dnswire.TypeRRSIG}, {"other.invalid.", dnswire.TypeA},
	}
}

type env struct {
	net        *fakedns.Net
	old, new   *fakedns.Zone
	parent     *fakedns.Zone
	oldS, newS []*fakedns.Server
}

func setup(oz, nz *fakedns.Zone) *env {
	e := &env{net: fakedns.NewNet(), old: oz, new: nz}
	e.oldS = []*fakedns.Server{e.net.Host("10.0.0.1", oz), e.net.Host("10.0.0.2", oz)}
	e.newS = []*fakedns.Server{e.net.Host("10.0.1.1", nz), e.net.Host("10.0.1.2", nz)}
	return e
}

func (e *env) withParent(ds bool) *env {
	e.parent = fakedns.NewZone("test.", 1, false)
	e.parent.Delegate(e.old, []string{"ns1.old.test.", "ns2.old.test."}, nil, ds)
	e.net.Host("10.0.9.1", e.parent)
	return e
}

func srv(label, host, addr string) Server {
	return Server{Label: label, Host: host, Addr: netip.AddrPortFrom(netip.MustParseAddr(addr), 53)}
}

func (e *env) run(t *testing.T, mut ...func(*Config)) *Report {
	t.Helper()
	cfg := Config{
		Zone: zoneName,
		Old:  []Server{srv("ns1.old", "ns1.old.test.", "10.0.0.1"), srv("ns2.old", "ns2.old.test.", "10.0.0.2")},
		New:  []Server{srv("ns1.new", "ns1.new.test.", "10.0.1.1"), srv("ns2.new", "ns2.new.test.", "10.0.1.2")},
		Plan: BuildPlan(zoneName, entries()), Source: "test", Exchanger: e.net, Now: func() time.Time { return t0 },
		ProbeLabel: "probe-x", NoParent: e.parent == nil,
	}
	if e.parent != nil {
		cfg.ParentServers = []netip.AddrPort{netip.MustParseAddrPort("10.0.9.1:53")}
	}
	for _, m := range mut {
		m(&cfg)
	}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return rep
}

func find(rep *Report, check, name string) []Finding {
	var out []Finding
	for _, f := range rep.Findings {
		if f.Check == check && (name == "" || f.Name == name) {
			out = append(out, f)
		}
	}
	return out
}

func mustFind(t *testing.T, rep *Report, check, name string) Finding {
	t.Helper()
	fs := find(rep, check, name)
	if len(fs) == 0 {
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.Severity.String()+" "+f.Check+" "+f.Name+" "+f.Type+": "+f.Message)
		}
		t.Fatalf("no %s finding for %q; got:\n%s", check, name, strings.Join(got, "\n"))
	}
	return fs[0]
}

func noWorseThan(t *testing.T, rep *Report, max Severity) {
	t.Helper()
	for _, f := range rep.Findings {
		if f.Severity > max {
			t.Errorf("unexpected %s %s %s %s: %s", f.Severity, f.Check, f.Name, f.Type, f.Message)
		}
	}
}

func TestPlan(t *testing.T) {
	p := BuildPlan(zoneName, entries())
	got := map[string]string{}
	for _, q := range p.Queries {
		got[q.Name+" "+q.Type.String()] = q.Why
	}
	for _, want := range []string{"www.example.test. AAAA", "sub.example.test. NS", "blog.example.test. CNAME", "_sip._tcp.example.test. TYPE33"} {
		if _, ok := got[strings.Replace(want, "TYPE33", "SRV", 1)]; !ok {
			t.Errorf("missing query %s in %v", want, got)
		}
	}
	if got["blog.example.test. A"] != "alias" {
		t.Errorf("no alias query for the CNAME owner")
	}
	if got["b.example.test. A"] != "empty non-terminal" || got["_tcp.example.test. A"] != "empty non-terminal" {
		t.Errorf("empty non-terminals not queried: %v", got)
	}
	for _, bad := range []string{"ns.sub.example.test. A", "example.test. SOA", "example.test. NS", "example.test. RRSIG", "other.invalid. A"} {
		if _, ok := got[bad]; ok {
			t.Errorf("%s must not be queried", bad)
		}
	}
	if p.Skipped != 4 { // glue, SOA, RRSIG, out of zone
		t.Errorf("skipped = %d, want 4", p.Skipped)
	}
	if ts := p.WildcardParents["apps.example.test."]; len(ts) != 1 || ts[0] != dnswire.TypeA {
		t.Errorf("wildcard parents = %v", p.WildcardParents)
	}
}

func TestIdenticalIsOK(t *testing.T) {
	oz := oldZone(false)
	rep := setup(oz, newZone(oz)).run(t)
	noWorseThan(t, rep, Info)
	if rep.Status != "OK" {
		t.Fatalf("status %s", rep.Status)
	}
	mustFind(t, rep, "coverage", zoneName)
	mustFind(t, rep, "soa", zoneName)
}

func TestRecordDifferences(t *testing.T) {
	oz := oldZone(false)
	nz := newZone(oz)
	nz.Remove("www."+zoneName, dnswire.TypeAAAA)
	nz.Remove("mx."+zoneName, dnswire.TypeA)
	nz.Addr("mx."+zoneName, "192.0.2.26")
	nz.Remove(zoneName, dnswire.TypeA)
	nz.Add(dnswire.RR{Name: zoneName, Type: dnswire.TypeA, TTL: 60, Data: &dnswire.A{Addr: netip.MustParseAddr("192.0.2.10")}})
	nz.Remove(zoneName, dnswire.TypeTXT)
	nz.Add(dnswire.RR{Name: zoneName, Type: dnswire.TypeTXT, TTL: 3600, Data: &dnswire.TXT{Strings: []string{"v=spf1 mx -all"}}})
	nz.Addr("extra."+zoneName, "192.0.2.99")
	rep := setup(oz, nz).run(t, func(c *Config) {
		c.Plan.Queries = append(c.Plan.Queries, Query{Name: "extra." + zoneName, Type: dnswire.TypeA})
	})
	if f := mustFind(t, rep, "missing", "www."+zoneName); f.Type != "AAAA" || f.Severity != Critical || f.Server != "ns1.new,ns2.new" {
		t.Errorf("missing finding = %+v", f)
	}
	f := mustFind(t, rep, "rrset-differs", "mx."+zoneName)
	if len(f.Old) != 1 || f.Old[0] != "192.0.2.25" || f.New[0] != "192.0.2.26" {
		t.Errorf("rrset diff = %v / %v", f.Old, f.New)
	}
	if f := mustFind(t, rep, "ttl-differs", zoneName); f.Old[0] != "3600" || f.New[0] != "60" {
		t.Errorf("ttl = %+v", f)
	}
	mustFind(t, rep, "txt-split-differs", zoneName)
	mustFind(t, rep, "extra", "extra."+zoneName)
	if rep.Status != "CRITICAL" {
		t.Errorf("status = %s", rep.Status)
	}
}

func TestCaseAndCompressionInsensitive(t *testing.T) {
	oz := oldZone(false)
	nz := newZone(oz)
	nz.Remove(zoneName, dnswire.TypeMX)
	nz.Add(dnswire.RR{Name: zoneName, Type: dnswire.TypeMX, TTL: 3600, Data: &dnswire.MX{Preference: 10, Host: "MX.Example.TEST."}})
	rep := setup(oz, nz).run(t)
	noWorseThan(t, rep, Info)
}

func TestCNAMEFlattening(t *testing.T) {
	oz := oldZone(false)
	nz := newZone(oz)
	nz.Remove("blog."+zoneName, dnswire.TypeCNAME)
	nz.Addr("blog."+zoneName, "198.51.100.7")
	rep := setup(oz, nz).run(t)
	fs := find(rep, "cname-flattened", "blog."+zoneName)
	if len(fs) != 2 {
		t.Fatalf("want CNAME and A flattening findings, got %+v", fs)
	}
	noWorseThan(t, rep, Warning)
}

func TestWildcardAndENT(t *testing.T) {
	oz := oldZone(false)
	nz := newZone(oz)
	nz.Remove("*.apps."+zoneName, dnswire.TypeA)
	rep := setup(oz, nz).run(t)
	mustFind(t, rep, "missing", "*.apps."+zoneName)
	if f := mustFind(t, rep, "wildcard-differs", "probe-x.apps."+zoneName); f.Severity != Critical {
		t.Errorf("severity %v", f.Severity)
	}
	// apps.example.test. was an empty non-terminal and now does not exist.
	mustFind(t, rep, "nxdomain-cut", "apps."+zoneName)

	// A wildcard at the apex on the new side only changes NXDOMAIN answers.
	nz = newZone(oz)
	nz.Addr("*."+zoneName, "192.0.2.77")
	rep = setup(oz, nz).run(t)
	if f := mustFind(t, rep, "wildcard-differs", "probe-x."+zoneName); !strings.Contains(f.Message, "NXDOMAIN") {
		t.Errorf("%s", f.Message)
	}
}

func TestNXDomainCutCompare(t *testing.T) {
	q := Query{Name: "b." + zoneName, Type: dnswire.TypeA}
	f, ok := compareAnswers(q, &Answer{Kind: KindNoData}, &Answer{Kind: KindNXDomain})
	if !ok || f.Check != "nxdomain-cut" || f.Severity != Critical {
		t.Fatalf("got %+v", f)
	}
	f, ok = compareAnswers(q, &Answer{Kind: KindNXDomain}, &Answer{Kind: KindNoData})
	if !ok || f.Check != "negative-differs" {
		t.Fatalf("got %+v", f)
	}
}

func TestDelegationDiffers(t *testing.T) {
	oz := oldZone(false)
	nz := newZone(oz)
	nz.Remove("sub."+zoneName, dnswire.TypeNS)
	nz.Add(dnswire.RR{Name: "sub." + zoneName, Type: dnswire.TypeNS, TTL: 86400, Data: &dnswire.NS{Host: "ns.elsewhere.test."}})
	rep := setup(oz, nz).run(t)
	if f := mustFind(t, rep, "referral-differs", "sub."+zoneName); f.Severity != Critical {
		t.Errorf("%+v", f)
	}
}

func TestNewServerUnusable(t *testing.T) {
	oz := oldZone(false)
	e := setup(oz, newZone(oz))
	e.newS[1].Behavior = fakedns.Refuse
	rep := e.run(t)
	f := mustFind(t, rep, "new-unusable", zoneName)
	if f.Server != "ns2.new" || !strings.Contains(f.Message, "REFUSED") {
		t.Errorf("%+v", f)
	}
	// Records are still compared on the working server, without noise
	// from the refusing one.
	if n := len(find(rep, "new-unusable", "")); n != 1 {
		t.Errorf("%d new-unusable findings, want 1", n)
	}
}

func TestNewServerLame(t *testing.T) {
	oz := oldZone(false)
	e := setup(oz, newZone(oz))
	e.newS[0].Behavior = fakedns.NonAuth
	rep := e.run(t)
	if f := mustFind(t, rep, "new-unusable", zoneName); !strings.Contains(f.Message, "lame") {
		t.Errorf("%+v", f)
	}
}

func TestNoReference(t *testing.T) {
	oz := oldZone(false)
	e := setup(oz, newZone(oz))
	e.oldS[0].Behavior, e.oldS[1].Behavior = fakedns.Down, fakedns.Refuse
	_, err := Run(context.Background(), Config{Zone: zoneName, Exchanger: e.net, Plan: BuildPlan(zoneName, entries()), NoParent: true,
		Old: []Server{srv("o1", "", "10.0.0.1"), srv("o2", "", "10.0.0.2")}, New: []Server{srv("n1", "", "10.0.1.1")}})
	if err != ErrNoReference {
		t.Fatalf("err = %v", err)
	}
}

func TestApexNSAndSerialDrift(t *testing.T) {
	oz := oldZone(false)
	stale := oz.Clone()
	stale.SetSerial(2026123002)
	e := setup(oz, stale) // the new zone still has the old apex NS
	e.net.Servers[netip.MustParseAddr("10.0.1.2")].Zones = []*fakedns.Zone{oz}
	rep := e.run(t)
	f := mustFind(t, rep, "new-apex-ns", zoneName)
	if !strings.Contains(f.Message, "still names old servers") {
		t.Errorf("%+v", f)
	}
	mustFind(t, rep, "new-serial-drift", zoneName)
}

func TestSOANegativeTTL(t *testing.T) {
	oz := oldZone(false)
	nz := newZone(oz)
	nz.Remove(zoneName, dnswire.TypeSOA)
	nz.Add(dnswire.RR{Name: zoneName, Type: dnswire.TypeSOA, TTL: 3600, Data: &dnswire.SOA{MName: "ns1.new.test.", RName: "dns.new.test.", Serial: 1, Refresh: 1, Retry: 1, Expire: 1, Minimum: 3600}})
	rep := setup(oz, nz).run(t)
	if f := mustFind(t, rep, "soa-negative-ttl", zoneName); !strings.Contains(f.Message, "longer") {
		t.Errorf("%+v", f)
	}
}

func TestParentDelegation(t *testing.T) {
	oz := oldZone(false)
	rep := setup(oz, newZone(oz)).withParent(false).run(t)
	d := rep.Delegation
	if d == nil || len(d.NS) != 2 || d.NSTTL != 86400 || !d.DSKnown || len(d.DS) != 0 {
		t.Fatalf("delegation = %+v", d)
	}
	if f := mustFind(t, rep, "delegation", zoneName); !strings.Contains(f.Message, "24h (1d)") {
		t.Errorf("%s", f.Message)
	}
	noWorseThan(t, rep, Info)

	// Old servers given that the parent does not delegate to.
	rep = setup(oz, newZone(oz)).withParent(false).run(t, func(c *Config) {
		c.Old = []Server{srv("ns9.old", "ns9.old.test.", "10.0.0.1")}
	})
	mustFind(t, rep, "delegation-not-old", zoneName)
}

// recursive answers RD queries like a resolver would for the parent lookup,
// and passes everything else to the fake authoritative network.
type recursive struct{ *fakedns.Net }

func (r recursive) Exchange(ctx context.Context, ap netip.AddrPort, q *dnswire.Msg) (*dnswire.Msg, time.Duration, error) {
	if !q.RecursionDesired {
		return r.Net.Exchange(ctx, ap, q)
	}
	resp := &dnswire.Msg{Header: dnswire.Header{ID: q.ID, Response: true, RecursionAvailable: true}, Question: q.Question}
	qq := q.Question[0]
	switch {
	case qq.Type == dnswire.TypeSOA && qq.Name == "test.":
		resp.Answer = []dnswire.RR{{Name: "test.", Type: dnswire.TypeSOA, Class: 1, TTL: 60, Data: &dnswire.SOA{MName: "ns.parent.test.", RName: "x.test."}}}
	case qq.Type == dnswire.TypeNS && qq.Name == "test.":
		resp.Answer = []dnswire.RR{{Name: "test.", Type: dnswire.TypeNS, Class: 1, TTL: 60, Data: &dnswire.NS{Host: "ns.parent.test."}}}
	case qq.Type == dnswire.TypeA && qq.Name == "ns.parent.test.":
		resp.Answer = []dnswire.RR{{Name: qq.Name, Type: dnswire.TypeA, Class: 1, TTL: 60, Data: &dnswire.A{Addr: netip.MustParseAddr("10.0.9.1")}}}
	}
	return resp, time.Millisecond, nil
}

func TestParentViaResolver(t *testing.T) {
	oz := oldZone(true).Sign(t0.Add(-time.Hour), t0.Add(240*time.Hour))
	e := setup(oz, newZone(oz).Sign(t0.Add(-time.Hour), t0.Add(240*time.Hour))).withParent(true)
	res := netip.MustParseAddrPort("10.0.8.8:53")
	rep := e.run(t, func(c *Config) {
		c.ParentServers = nil
		c.Resolver = &res
		c.Exchanger = recursive{e.net}
	})
	if rep.Delegation == nil || rep.Delegation.Parent != "test." || len(rep.Delegation.DS) != 1 {
		t.Fatalf("delegation = %+v (findings %+v)", rep.Delegation, rep.Findings)
	}
	// Same keys on both sides (key material moved): nothing to report.
	noWorseThan(t, rep, Info)
	if len(find(rep, "dnssec-ds-mismatch", "")) != 0 {
		t.Error("unexpected DS mismatch")
	}
}

func TestParentUnavailable(t *testing.T) {
	oz := oldZone(false)
	e := setup(oz, newZone(oz))
	rep := e.run(t, func(c *Config) { c.NoParent = false })
	mustFind(t, rep, "parent-unavailable", zoneName)
}

func signed(z *fakedns.Zone) *fakedns.Zone { return z.Sign(t0.Add(-time.Hour), t0.Add(240*time.Hour)) }

func TestDNSSECNewUnsigned(t *testing.T) {
	oz := signed(oldZone(true))
	nz := newZone(oldZone(false))
	rep := setup(oz, nz).withParent(true).run(t)
	if f := mustFind(t, rep, "dnssec-new-unsigned", zoneName); f.Severity != Critical || len(f.Old) != 1 {
		t.Errorf("%+v", f)
	}
}

func TestDNSSECNewKeysWithoutDS(t *testing.T) {
	oz := signed(oldZone(true))
	nz := newZone(oldZone(false))
	nz2 := fakedns.NewZone(zoneName, 2026123001, true) // fresh keys at the new provider
	nz.KSK, nz.ZSK = nz2.KSK, nz2.ZSK
	nz.Add(dnswire.RR{Name: zoneName, Type: dnswire.TypeDNSKEY, TTL: 3600, Data: nz.KSK.DNSKEY},
		dnswire.RR{Name: zoneName, Type: dnswire.TypeDNSKEY, TTL: 3600, Data: nz.ZSK.DNSKEY})
	signed(nz)
	rep := setup(oz, nz).withParent(true).run(t)
	f := mustFind(t, rep, "dnssec-ds-mismatch", zoneName)
	if f.Severity != Critical {
		t.Errorf("%+v", f)
	}
	// Unsigned parent delegation: the new provider's DS is suggested instead.
	rep = setup(oz, nz).withParent(false).run(t)
	f = mustFind(t, rep, "dnssec-ds-to-publish", zoneName)
	if len(f.New) != 1 || !strings.HasPrefix(f.New[0], zoneName+" IN DS ") {
		t.Errorf("%+v", f)
	}
	noWorseThan(t, rep, Info)
}

func TestDNSSECMultiSigner(t *testing.T) {
	oz := signed(oldZone(true))
	// The new provider imported the KSK (DS still matches) but signs with
	// its own ZSK, which the old provider does not publish.
	nz := newZone(oldZone(false))
	nz.KSK, nz.ZSK = oz.KSK, fakedns.NewKey(false)
	nz.Add(dnswire.RR{Name: zoneName, Type: dnswire.TypeDNSKEY, TTL: 3600, Data: nz.KSK.DNSKEY},
		dnswire.RR{Name: zoneName, Type: dnswire.TypeDNSKEY, TTL: 3600, Data: nz.ZSK.DNSKEY})
	signed(nz)
	rep := setup(oz, nz).withParent(true).run(t)
	if len(find(rep, "dnssec-ds-mismatch", "")) != 0 || len(find(rep, "dnssec-new-bogus", "")) != 0 {
		t.Fatalf("unexpected DNSSEC failure: %+v", rep.Findings)
	}
	fs := find(rep, "dnssec-not-cross-signed", zoneName)
	if len(fs) != 4 { // both directions, both new servers
		t.Fatalf("not-cross-signed findings = %d: %+v", len(fs), rep.Findings)
	}
	noWorseThan(t, rep, Warning)
}

func TestDNSSECExpiredSignatures(t *testing.T) {
	oz := signed(oldZone(true))
	nz := newZone(oz).Sign(t0.Add(-20*24*time.Hour), t0.Add(-time.Hour))
	rep := setup(oz, nz).withParent(true).run(t)
	f := mustFind(t, rep, "dnssec-new-bogus", zoneName)
	if !strings.Contains(f.Message, "expired") && !strings.Contains(f.Message, "validity") {
		t.Errorf("%s", f.Message)
	}
}

func TestOldInconsistent(t *testing.T) {
	oz := oldZone(false)
	e := setup(oz, newZone(oz))
	other := oz.Clone()
	other.Remove("www."+zoneName, dnswire.TypeA)
	other.Addr("www."+zoneName, "192.0.2.11")
	e.net.Servers[netip.MustParseAddr("10.0.0.2")].Zones = []*fakedns.Zone{other}
	rep := e.run(t)
	if f := mustFind(t, rep, "old-inconsistent", "www."+zoneName); f.Server != "ns2.old" {
		t.Errorf("%+v", f)
	}
}

func TestRateLimiter(t *testing.T) {
	l := newLimiter(200)
	start := time.Now()
	for i := 0; i < 11; i++ {
		if err := l.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el < 45*time.Millisecond {
		t.Errorf("11 queries at 200 qps took %v", el)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := newLimiter(1).wait(ctx); err == nil {
		t.Error("cancelled context not honoured")
	}
}

func TestClassify(t *testing.T) {
	q := "x." + zoneName
	resp := &dnswire.Msg{Header: dnswire.Header{Response: true, Authoritative: true}}
	resp.Answer = []dnswire.RR{
		{Name: q, Type: dnswire.TypeCNAME, TTL: 30, Data: &dnswire.CNAME{Target: "Y.example.test."}},
		{Name: "y.example.test.", Type: dnswire.TypeA, TTL: 30, Data: &dnswire.A{Addr: netip.MustParseAddr("192.0.2.1")}},
	}
	a := Classify("s", q, dnswire.TypeA, resp, nil)
	if a.Kind != KindCNAME || a.Data[0] != "CNAME y.example.test." {
		t.Fatalf("%+v", a)
	}
	resp.Rcode = dnswire.RcodeServFail
	if a := Classify("s", q, dnswire.TypeA, resp, nil); a.Kind != KindServFail || a.Kind.Usable() {
		t.Fatalf("%+v", a)
	}
}
