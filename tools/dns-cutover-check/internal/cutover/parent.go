package cutover

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
)

// Delegation is what the parent zone publishes for the zone today.
type Delegation struct {
	Parent string   `json:"parent_zone"`
	Server string   `json:"parent_server"`
	NS     []string `json:"ns"`
	NSTTL  uint32   `json:"ns_ttl"`
	DS     []string `json:"ds,omitempty"`
	DSTTL  uint32   `json:"ds_ttl,omitempty"`
	dsRecs []*dnswire.DS
	// DSKnown is false when the DS query failed (DS state unknown).
	DSKnown bool `json:"ds_known"`
}

// parent locates the parent zone's servers and reads the delegation.
func (r *runner) parent(ctx context.Context) (*Delegation, []Finding) {
	z := r.cfg.Zone
	skip := func(err error) (*Delegation, []Finding) {
		return nil, []Finding{{Severity: Info, Check: "parent-unavailable", Name: z,
			Message: "parent zone not queried (" + err.Error() + "): DS and current-delegation checks skipped; give --parent-server or --resolver"}}
	}
	if z == "." {
		return skip(errors.New("the root zone has no parent"))
	}
	servers := r.cfg.ParentServers
	parentZone := ""
	if len(servers) == 0 {
		if r.cfg.Resolver == nil {
			return skip(errors.New("no recursive resolver available"))
		}
		var err error
		parentZone, servers, err = r.findParent(ctx, *r.cfg.Resolver)
		if err != nil {
			return skip(err)
		}
	}
	var lastErr error
	for _, ps := range servers {
		srv := Server{Label: ps.String(), Addr: ps}
		ns := r.ask(ctx, srv, z, dnswire.TypeNS, false, false)
		if !ns.Kind.Positive() || ns.Kind == KindCNAME {
			lastErr = fmt.Errorf("parent server %s answered the NS query with %s", ps, describe(ns))
			continue
		}
		d := &Delegation{Parent: parentZone, Server: ps.String(), NS: nsHosts(ns), NSTTL: ns.TTL}
		if d.Parent == "" && len(ns.RRs) > 0 {
			d.Parent = "(given server)"
		}
		ds := r.ask(ctx, srv, z, dnswire.TypeDS, true, false)
		switch ds.Kind {
		case KindData:
			d.DSKnown, d.DSTTL = true, ds.TTL
			for _, rr := range ds.RRs {
				if v, ok := rr.Data.(*dnswire.DS); ok {
					d.dsRecs = append(d.dsRecs, v)
					d.DS = append(d.DS, rr.Data.String())
				}
			}
			sort.Strings(d.DS)
		case KindNoData, KindNXDomain:
			d.DSKnown = true
		}
		return d, r.delegationFindings(d, ds)
	}
	return skip(lastErr)
}

func (r *runner) delegationFindings(d *Delegation, ds *Answer) []Finding {
	z := r.cfg.Zone
	dsText := "no DS (unsigned delegation)"
	if !d.DSKnown {
		dsText = "DS state unknown (" + describe(ds) + ")"
	} else if len(d.DS) > 0 {
		dsText = fmt.Sprintf("%d DS record(s), TTL %d", len(d.DS), d.DSTTL)
	}
	out := []Finding{{Severity: Info, Check: "delegation", Name: z, Type: "NS", Server: d.Server, New: d.NS,
		Message: fmt.Sprintf("the parent delegates to %s with TTL %d (resolvers may keep using the old servers for up to %s after the switch: keep the old provider serving at least that long); %s",
			strings.Join(d.NS, ", "), d.NSTTL, humanTTL(d.NSTTL), dsText)}}
	delegated := map[string]bool{}
	for _, h := range d.NS {
		delegated[h] = true
	}
	var notDelegated []string
	named := 0
	for _, s := range r.cfg.Old {
		if s.Host == "" {
			continue
		}
		named++
		if !delegated[s.Host] {
			notDelegated = append(notDelegated, s.Host)
		}
	}
	if named > 0 && len(notDelegated) == named {
		out = append(out, Finding{Severity: Warning, Check: "delegation-not-old", Name: z, Type: "NS",
			Message: "the parent does not delegate to any of the old servers given (" + strings.Join(notDelegated, ", ") +
				"): the reference answers may not be what clients see today"})
	}
	return out
}

// findParent asks the resolver for the zone enclosing the parent name and
// the addresses of its name servers.
func (r *runner) findParent(ctx context.Context, resolver netip.AddrPort) (string, []netip.AddrPort, error) {
	pname := dnswire.Parent(r.cfg.Zone)
	resp, err := r.raw(ctx, resolver, pname, dnswire.TypeSOA, false, true)
	if err != nil {
		return "", nil, fmt.Errorf("resolver %s: %w", resolver, err)
	}
	parent := ""
	for _, rr := range append(append([]dnswire.RR(nil), resp.Answer...), resp.Authority...) {
		if rr.Type == dnswire.TypeSOA && dnswire.IsSubdomain(pname, rr.Name) {
			parent = dnswire.CanonicalName(rr.Name)
			break
		}
	}
	if parent == "" {
		return "", nil, fmt.Errorf("resolver %s did not return the SOA of the zone enclosing %s (%s)", resolver, pname, dnswire.RcodeString(resp.Rcode))
	}
	resp, err = r.raw(ctx, resolver, parent, dnswire.TypeNS, false, true)
	if err != nil {
		return "", nil, fmt.Errorf("resolver %s: %w", resolver, err)
	}
	var hosts []string
	for _, rr := range resp.Answer {
		if ns, ok := rr.Data.(*dnswire.NS); ok && dnswire.EqualNames(rr.Name, parent) {
			hosts = append(hosts, dnswire.CanonicalName(ns.Host))
		}
	}
	sort.Strings(hosts)
	var addrs []netip.AddrPort
	for _, h := range hosts {
		if len(addrs) >= 4 {
			break
		}
		for _, t := range []dnswire.Type{dnswire.TypeA, dnswire.TypeAAAA} {
			resp, err := r.raw(ctx, resolver, h, t, false, true)
			if err != nil {
				continue
			}
			for _, rr := range resp.Answer {
				switch v := rr.Data.(type) {
				case *dnswire.A:
					addrs = append(addrs, netip.AddrPortFrom(v.Addr, 53))
				case *dnswire.AAAA:
					addrs = append(addrs, netip.AddrPortFrom(v.Addr, 53))
				}
			}
		}
	}
	if len(addrs) == 0 {
		return parent, nil, fmt.Errorf("no address found for the name servers of %s", parent)
	}
	return parent, addrs, nil
}

func humanTTL(s uint32) string {
	switch {
	case s >= 86400 && s%3600 == 0:
		return fmt.Sprintf("%dh (%gd)", s/3600, float64(s)/86400)
	case s >= 3600 && s%60 == 0:
		return fmt.Sprintf("%dm (%gh)", s/60, float64(s)/3600)
	default:
		return fmt.Sprintf("%ds", s)
	}
}
