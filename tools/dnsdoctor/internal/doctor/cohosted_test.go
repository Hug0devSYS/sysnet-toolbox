package doctor

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dnsdoctor/internal/dnssec"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dnsdoctor/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dnsdoctor/internal/fakedns"
)

// cohosted builds . -> test. -> co.test. -> example.co.test. where the
// servers of test. also serve co.test. (the layout of uk./co.uk.), so the
// walk never sees a referral to co.test.
func cohosted(t *testing.T, midSigned, midDS, breakMidDS bool) *Doctor {
	t.Helper()
	inc, exp := testNow.Add(-24*time.Hour), testNow.Add(21*24*time.Hour)
	nic := []string{"ns1.nic.test."}
	root := fakedns.NewZone(".", 1, true).NS("a.root-servers.test.")
	tld := fakedns.NewZone("test.", 1, true).NS(nic...).Addr(nic[0], tld1)
	mid := fakedns.NewZone("co.test.", 1, midSigned).NS(nic...)
	zone := fakedns.NewZone("example.co.test.", 1, true).
		NS("ns1.example.co.test.", "ns2.example.co.test.").
		Addr("ns1.example.co.test.", ns1Addr).Addr("ns2.example.co.test.", ns2Addr)
	root.Delegate(tld, nic, map[string][]string{nic[0]: {tld1}}, true)
	tld.Delegate(mid, nic, nil, midDS && !breakMidDS)
	if breakMidDS {
		ds, err := dnssec.ComputeDS("co.test.", fakedns.NewKey(true).DNSKEY, dnssec.DigestSHA256)
		if err != nil {
			t.Fatal(err)
		}
		tld.Add(dnswire.RR{Name: "co.test.", Type: dnswire.TypeDS, TTL: 86400, Data: ds})
	}
	mid.Delegate(zone, []string{"ns1.example.co.test.", "ns2.example.co.test."},
		map[string][]string{"ns1.example.co.test.": {ns1Addr}, "ns2.example.co.test.": {ns2Addr}}, true)
	for _, z := range []*fakedns.Zone{zone, mid, tld, root} {
		z.Sign(inc, exp)
	}
	n := fakedns.NewNet()
	n.Host(rootAddr, root)
	n.Host(tld1, tld, mid)
	n.Host(ns1Addr, zone)
	n.Host(ns2Addr, zone)
	ds, err := dnssec.ComputeDS(".", root.KSK.DNSKEY, dnssec.DigestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(n)
	r.Roots = []netip.Addr{netip.MustParseAddr(rootAddr)}
	return &Doctor{R: r, Opts: Options{DNSSEC: true, TrustAnchors: []*dnswire.DS{ds}, Now: func() time.Time { return testNow }}}
}

func TestCohostedIntermediateZone(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		midSigned, midDS, breakMidDS bool
		want                         string
		links                        int
	}{
		{"signed", true, true, false, DNSSECSecure, 4},
		{"signed without DS", true, false, false, DNSSECInsecure, 3},
		{"unsigned", false, false, false, DNSSECInsecure, 3},
		{"broken DS", true, false, true, DNSSECBogus, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := cohosted(t, tc.midSigned, tc.midDS, tc.breakMidDS).Diagnose(context.Background(), "example.co.test")
			if err != nil {
				t.Fatal(err)
			}
			if rep.DNSSEC.Status != tc.want || len(rep.DNSSEC.Chain) != tc.links {
				dump(t, rep)
				t.Fatalf("status %s, chain %+v; want %s with %d links", rep.DNSSEC.Status, rep.DNSSEC.Chain, tc.want, tc.links)
			}
			if got := rep.DNSSEC.Chain[2].Zone; got != "co.test." {
				t.Errorf("third link is %s, want co.test.", got)
			}
		})
	}
}

// dropType makes every query of one type time out, like a path that loses
// large DNSKEY responses.
type dropType struct {
	*fakedns.Net
	t dnswire.Type
}

func (d dropType) Exchange(ctx context.Context, ap netip.AddrPort, q *dnswire.Msg) (*dnswire.Msg, time.Duration, error) {
	if q.Question[0].Type == d.t && q.Question[0].Name == "example.test." {
		return nil, 0, context.DeadlineExceeded
	}
	return d.Net.Exchange(ctx, ap, q)
}

func TestIndeterminateIsNotOK(t *testing.T) {
	for _, typ := range []dnswire.Type{dnswire.TypeDNSKEY, dnswire.TypeDS} {
		w := newWorld(t, worldCfg{})
		d := w.doctor()
		d.R.X = dropType{w.net, typ}
		rep, err := d.Diagnose(context.Background(), "example.test")
		if err != nil {
			t.Fatal(err)
		}
		if rep.DNSSEC.Status != DNSSECIndeterminate {
			t.Fatalf("%s: status %s", typ, rep.DNSSEC.Status)
		}
		if !has(rep, CheckDNSSEC, SevWarning, "could not be validated") || rep.Summary.Status == "ok" {
			dump(t, rep)
			t.Errorf("%s: an unvalidated chain is reported as %q", typ, rep.Summary.Status)
		}
	}
}

func TestUnknownDigestTypeIsNotStale(t *testing.T) {
	inc, exp := testNow.Add(-24*time.Hour), testNow.Add(21*24*time.Hour)
	w := newWorld(t, worldCfg{})
	tld := w.net.Servers[netip.MustParseAddr(tld1)].Zones[0]
	tld.Add(dnswire.RR{Name: "example.test.", Type: dnswire.TypeDS, TTL: 86400, Data: &dnswire.DS{
		KeyTag: dnssec.KeyTag(w.zone.KSK.DNSKEY), Algorithm: dnssec.AlgED25519, DigestType: 5, Digest: make([]byte, 32)}})
	tld.Sign(inc, exp)
	rep, err := w.doctor().Diagnose(context.Background(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if rep.DNSSEC.Status != DNSSECSecure || has(rep, CheckDNSSEC, SevWarning, "stale DS") {
		dump(t, rep)
		t.Errorf("status %s", rep.DNSSEC.Status)
	}
}
