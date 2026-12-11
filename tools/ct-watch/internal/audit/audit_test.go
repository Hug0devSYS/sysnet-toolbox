package audit

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/ct"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/policy"
)

var now = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

type fakeSource struct {
	name  string
	certs []*ct.Cert
	err   error
}

func (f *fakeSource) Name() string { return f.name }
func (f *fakeSource) Fetch(context.Context, string, bool) ([]*ct.Cert, error) {
	return f.certs, f.err
}

func cert(serial string, names []string, nb time.Time, days int) *ct.Cert {
	c := &ct.Cert{Key: "serial:" + serial, Serial: serial, DNSNames: names, NotBefore: nb, NotAfter: nb.Add(time.Duration(days)*24*time.Hour - time.Second), IssuerOrg: "Let's Encrypt", IssuerCN: "R11"}
	return c
}

func TestMaxValidity(t *testing.T) {
	cases := []struct {
		nb   time.Time
		days int
	}{
		{time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC), 0},
		{time.Date(2020, 9, 1, 0, 0, 0, 0, time.UTC), 398},
		{time.Date(2026, 3, 14, 23, 59, 59, 0, time.UTC), 398},
		{time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), 200},
		{time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC), 100},
		{time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), 47},
	}
	for _, c := range cases {
		lim, _ := maxValidity(c.nb)
		if int(lim.Hours()/24) != c.days {
			t.Errorf("%v: %v", c.nb, lim)
		}
	}
}

func TestRunPartialSourceAndValidity(t *testing.T) {
	p := &policy.Policy{Domains: []string{"example.com"}}
	nb := now.Add(-10 * 24 * time.Hour)
	ok := &fakeSource{name: "a", certs: []*ct.Cert{
		cert("1", []string{"www.example.com"}, nb, 200), // exactly the limit: fine
		cert("2", []string{"api.example.com"}, nb, 201), // one day too long
	}}
	bad := &fakeSource{name: "b", err: errors.New("boom")}
	rep := Run(context.Background(), Config{Policy: p, Sources: []ct.Source{ok, bad}, Now: now, NewSeverity: finding.Info})
	if rep.Status != finding.Warning || rep.Summary.Certificates != 2 {
		t.Fatalf("status %v, %d certs", rep.Status, rep.Summary.Certificates)
	}
	var partial bool
	for _, f := range rep.Findings {
		if f.Check == "source" && f.Severity == finding.Info {
			partial = true
		}
	}
	if !partial {
		t.Fatal("partial source failure not reported")
	}
	for _, c := range rep.Certificates {
		if (c.Serial == "2") != (len(c.Findings) == 1 && c.Findings[0].Check == "validity") {
			t.Errorf("%s: %+v", c.Serial, c.Findings)
		}
	}
	rep = Run(context.Background(), Config{Policy: p, Sources: []ct.Source{bad}, Now: now})
	if rep.Status != finding.Unknown {
		t.Fatalf("all sources failed: %v", rep.Status)
	}
}
