package cutover

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/transport"
)

// Server is one authoritative server of a side.
type Server struct {
	// Label identifies the server in the report ("ns1.old.example (192.0.2.1)").
	Label string
	// Host is the server's canonical host name, empty when given as an address.
	Host string
	Addr netip.AddrPort
}

// Config drives a comparison.
type Config struct {
	Zone     string
	Old, New []Server
	Plan     Plan
	// Source describes where the names came from (for the coverage note).
	Source string

	// Resolver is a recursive resolver used to locate the parent zone's
	// servers. ParentServers, when set, are queried directly instead.
	Resolver      *netip.AddrPort
	ParentServers []netip.AddrPort
	NoParent      bool

	Exchanger   transport.Exchanger
	Concurrency int     // parallel queries; default 8
	Rate        float64 // queries per second over all servers; 0 = unlimited
	Now         func() time.Time
	// ProbeLabel is the random label used for non-existent-name probes.
	ProbeLabel string
}

// Report is the result of a comparison.
type Report struct {
	Zone       string         `json:"zone"`
	Old        []string       `json:"old_servers"`
	New        []string       `json:"new_servers"`
	Source     string         `json:"source"`
	Queries    int            `json:"queries_compared"`
	Skipped    int            `json:"entries_skipped"`
	Delegation *Delegation    `json:"delegation,omitempty"`
	Findings   []Finding      `json:"findings"`
	Counts     map[string]int `json:"counts"`
	Status     string         `json:"status"`
}

// ErrNoReference is returned when no old server answers for the zone.
var ErrNoReference = errors.New("no old server answers authoritatively for the zone: nothing to compare with")

// Run performs the comparison.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	cfg.Zone = dnswire.CanonicalName(cfg.Zone)
	if cfg.Exchanger == nil {
		return nil, errors.New("no exchanger")
	}
	if len(cfg.Old) == 0 || len(cfg.New) == 0 {
		return nil, errors.New("at least one old and one new server are required")
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 8
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ProbeLabel == "" {
		var b [6]byte
		_, _ = rand.Read(b[:])
		cfg.ProbeLabel = "dns-cutover-probe-" + hex.EncodeToString(b[:])
	}
	r := &runner{cfg: cfg, lim: newLimiter(cfg.Rate)}
	rep := &Report{Zone: cfg.Zone, Source: cfg.Source, Skipped: cfg.Plan.Skipped, Counts: map[string]int{}, Findings: []Finding{}}
	for _, s := range cfg.Old {
		rep.Old = append(rep.Old, s.Label)
	}
	for _, s := range cfg.New {
		rep.New = append(rep.New, s.Label)
	}

	// 1. Apex: which servers serve the zone at all.
	apex := r.apex(ctx)
	rep.Findings = append(rep.Findings, apex.findings...)
	if len(apex.oldOK) == 0 {
		return rep, ErrNoReference
	}

	// 2. Parent: current delegation and DS.
	if !cfg.NoParent {
		d, fs := r.parent(ctx)
		rep.Delegation = d
		rep.Findings = append(rep.Findings, fs...)
	}

	// 3. Every RRset, plus probes, on the usable servers.
	queries := append(append([]Query(nil), cfg.Plan.Queries...), cfg.Plan.probes(cfg.Zone, cfg.ProbeLabel)...)
	rep.Queries = len(queries)
	if len(apex.newOK) > 0 {
		rep.Findings = append(rep.Findings, r.compareAll(ctx, queries, apex.oldOK, apex.newOK)...)
	}

	// 4. DNSSEC transition.
	rep.Findings = append(rep.Findings, dnssecFindings(cfg.Zone, rep.Delegation, apex, cfg.Now())...)

	if err := ctx.Err(); err != nil {
		return rep, err
	}
	rep.Findings = append(rep.Findings, Finding{Severity: Info, Check: "coverage", Name: cfg.Zone,
		Message: fmt.Sprintf("%d queries compared (%d from %s, %d probes) on %d old and %d new server(s); %d entries skipped (glue, occluded, DNSSEC or out-of-zone)",
			len(queries), len(cfg.Plan.Queries), cfg.Source, len(queries)-len(cfg.Plan.Queries), len(apex.oldOK), len(apex.newOK), cfg.Plan.Skipped)})
	SortFindings(rep.Findings)
	worst := Info
	for _, f := range rep.Findings {
		rep.Counts[f.Severity.String()]++
		if f.Severity > worst {
			worst = f.Severity
		}
	}
	rep.Status = map[Severity]string{Info: "OK", Warning: "WARNING", Critical: "CRITICAL"}[worst]
	return rep, nil
}

type runner struct {
	cfg Config
	lim *limiter
}

func (r *runner) ask(ctx context.Context, s Server, name string, t dnswire.Type, do, rd bool) *Answer {
	resp, err := r.raw(ctx, s.Addr, name, t, do, rd)
	return Classify(s.Label, dnswire.CanonicalName(name), t, resp, err)
}

func (r *runner) raw(ctx context.Context, addr netip.AddrPort, name string, t dnswire.Type, do, rd bool) (*dnswire.Msg, error) {
	if err := r.lim.wait(ctx); err != nil {
		return nil, err
	}
	q := dnswire.NewQuery(transport.RandomID(), name, t, do)
	q.RecursionDesired = rd
	resp, _, err := r.cfg.Exchanger.Exchange(ctx, addr, q)
	return resp, err
}

// apexResult holds the per-server apex answers reused by the DNSSEC analysis.
type apexResult struct {
	oldOK, newOK []Server
	soa          map[string]*Answer // by server label
	dnskey       map[string]*Answer
	findings     []Finding
}

func (r *runner) apex(ctx context.Context) apexResult {
	z := r.cfg.Zone
	res := apexResult{soa: map[string]*Answer{}, dnskey: map[string]*Answer{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	nsAns := map[string]*Answer{}
	all := append(append([]Server(nil), r.cfg.Old...), r.cfg.New...)
	for _, s := range all {
		wg.Add(1)
		go func(s Server) {
			defer wg.Done()
			soa := r.ask(ctx, s, z, dnswire.TypeSOA, true, false)
			var ns, key *Answer
			if soa.Kind == KindData {
				ns = r.ask(ctx, s, z, dnswire.TypeNS, false, false)
				key = r.ask(ctx, s, z, dnswire.TypeDNSKEY, true, false)
			}
			mu.Lock()
			res.soa[s.Label], nsAns[s.Label], res.dnskey[s.Label] = soa, ns, key
			mu.Unlock()
		}(s)
	}
	wg.Wait()

	usable := func(side string, ss []Server, sev Severity, check string) []Server {
		var ok []Server
		for _, s := range ss {
			a := res.soa[s.Label]
			if a.Kind == KindData {
				ok = append(ok, s)
				continue
			}
			if a.Unreachable {
				res.findings = append(res.findings, Finding{Severity: Info, Check: "family-skipped", Name: z, Server: s.Label,
					Message: "not compared: this host has no route to the server's address family (" + a.Error + "); run from a dual-stack host or use -4"})
				continue
			}
			msg := "does not serve the zone: SOA query got " + describe(a)
			if side == "new" {
				msg += "; the zone must be loaded on the new provider before the switch"
			}
			res.findings = append(res.findings, Finding{Severity: sev, Check: check, Name: z, Type: "SOA", Server: s.Label, Message: msg})
		}
		return ok
	}
	res.oldOK = usable("old", r.cfg.Old, Warning, "old-unusable")
	res.newOK = usable("new", r.cfg.New, Critical, "new-unusable")

	soaOf := func(s Server) *dnswire.SOA {
		a := res.soa[s.Label]
		if a == nil || len(a.RRs) == 0 {
			return nil
		}
		v, _ := a.RRs[0].Data.(*dnswire.SOA)
		return v
	}
	side := func(name string, ss []Server) string {
		var parts []string
		for _, s := range ss {
			if v := soaOf(s); v != nil {
				parts = append(parts, fmt.Sprintf("%s serial %d", s.Label, v.Serial))
			}
		}
		if len(ss) > 0 {
			if v := soaOf(ss[0]); v != nil {
				return fmt.Sprintf("%s: primary %s, negative TTL %d, %s", name, v.MName, v.Minimum, strings.Join(parts, ", "))
			}
		}
		return name + ": no SOA"
	}
	res.findings = append(res.findings, Finding{Severity: Info, Check: "soa", Name: z, Type: "SOA",
		Message: side("old", res.oldOK) + "; " + side("new", res.newOK)})
	if len(res.newOK) > 0 && len(res.oldOK) > 0 {
		o, n := soaOf(res.oldOK[0]), soaOf(res.newOK[0])
		if o.Minimum != n.Minimum {
			res.findings = append(res.findings, Finding{Severity: Warning, Check: "soa-negative-ttl", Name: z, Type: "SOA",
				Old: []string{fmt.Sprint(o.Minimum)}, New: []string{fmt.Sprint(n.Minimum)},
				Message: fmt.Sprintf("negative-caching TTL (SOA MINIMUM) changes from %d to %d: NXDOMAIN answers are cached %s", o.Minimum, n.Minimum,
					map[bool]string{true: "longer", false: "shorter"}[n.Minimum > o.Minimum])})
		}
		serials := map[uint32][]string{}
		for _, s := range res.newOK {
			serials[soaOf(s).Serial] = append(serials[soaOf(s).Serial], s.Label)
		}
		if len(serials) > 1 {
			var parts []string
			for v, ls := range serials {
				parts = append(parts, fmt.Sprintf("%d on %s", v, strings.Join(ls, ",")))
			}
			sort.Strings(parts)
			res.findings = append(res.findings, Finding{Severity: Warning, Check: "new-serial-drift", Name: z, Type: "SOA",
				Message: "the new servers serve different serials (" + strings.Join(parts, "; ") + "): wait for replication before switching"})
		}
	}
	if len(res.newOK) > 0 && len(res.oldOK) > 0 {
		res.findings = append(res.findings, r.apexNS(nsAns, res.oldOK, res.newOK)...)
	}
	return res
}

func nsHosts(a *Answer) []string {
	if a == nil {
		return nil
	}
	var out []string
	for _, rr := range a.RRs {
		if ns, ok := rr.Data.(*dnswire.NS); ok {
			out = append(out, dnswire.CanonicalName(ns.Host))
		}
	}
	sort.Strings(out)
	return out
}

func (r *runner) apexNS(nsAns map[string]*Answer, oldOK, newOK []Server) []Finding {
	z := r.cfg.Zone
	var out []Finding
	newNS := nsHosts(nsAns[newOK[0].Label])
	f := Finding{Severity: Warning, Check: "new-apex-ns", Name: z, Type: "NS", Server: newOK[0].Label}
	if len(newNS) == 0 {
		f.Severity = Critical
		f.Message = "the new servers serve no apex NS RRset (" + describe(nsAns[newOK[0].Label]) + ")"
		return append(out, f)
	}
	oldHosts := map[string]bool{}
	for _, s := range r.cfg.Old {
		if s.Host != "" {
			oldHosts[s.Host] = true
		}
	}
	for _, h := range nsHosts(nsAns[oldOK[0].Label]) {
		oldHosts[h] = true
	}
	newHosts := map[string]bool{}
	for _, s := range r.cfg.New {
		if s.Host != "" {
			newHosts[s.Host] = true
		}
	}
	var stale, unexpected, absent []string
	served := map[string]bool{}
	for _, h := range newNS {
		served[h] = true
		switch {
		case newHosts[h]:
		case oldHosts[h]:
			stale = append(stale, h)
		case len(newHosts) > 0:
			unexpected = append(unexpected, h)
		}
	}
	for h := range newHosts {
		if !served[h] {
			absent = append(absent, h)
		}
	}
	sort.Strings(absent)
	if len(stale) > 0 {
		g := f
		g.Message = "the new zone's apex NS still names old servers (" + strings.Join(stale, ", ") +
			"): after the switch, resolvers that trust the child's NS RRset (RFC 2181 ranking) keep querying the old provider"
		g.New = newNS
		out = append(out, g)
	}
	if len(unexpected) > 0 || len(absent) > 0 {
		g := f
		var parts []string
		if len(absent) > 0 {
			parts = append(parts, "not listed: "+strings.Join(absent, ", "))
		}
		if len(unexpected) > 0 {
			parts = append(parts, "listed but not given with --new: "+strings.Join(unexpected, ", "))
		}
		g.Message = "the new zone's apex NS RRset differs from the --new servers (" + strings.Join(parts, "; ") +
			"): the NS set registered at the parent must match it"
		g.New = newNS
		out = append(out, g)
	}
	return out
}

// compareAll runs every query on every usable server and compares.
func (r *runner) compareAll(ctx context.Context, queries []Query, olds, news []Server) []Finding {
	results := make([][]Finding, len(queries))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < r.cfg.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				q := queries[i]
				var oa, na []*Answer
				for _, s := range olds {
					oa = append(oa, r.ask(ctx, s, q.Name, q.Type, false, false))
				}
				for _, s := range news {
					na = append(na, r.ask(ctx, s, q.Name, q.Type, false, false))
				}
				if ctx.Err() == nil {
					results[i] = compareQuery(q, oa, na)
				}
			}
		}()
	}
	for i := range queries {
		if ctx.Err() != nil {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	var out []Finding
	for _, fs := range results {
		out = append(out, fs...)
	}
	return out
}

// limiter spaces queries to at most rate per second.
type limiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

func newLimiter(rate float64) *limiter {
	if rate <= 0 {
		return &limiter{}
	}
	return &limiter{interval: time.Duration(float64(time.Second) / rate)}
}

func (l *limiter) wait(ctx context.Context) error {
	if l.interval == 0 {
		return ctx.Err()
	}
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	at := l.next
	l.next = l.next.Add(l.interval)
	l.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return ctx.Err()
}
