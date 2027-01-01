package trace

import (
	"context"
	"fmt"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace/internal/probe"
)

// try sends up to Queries probes of one size and TTL on a flow and returns
// the first answer (or the last timeout).
func (e *engine) try(ctx context.Context, fl probe.Flow, ttl, size int, count *int) (probe.Result, error) {
	var r probe.Result
	var err error
	for q := 0; q < e.opt.Queries; q++ {
		r, err = e.probe(ctx, fl, ttl, size)
		if err != nil {
			return r, err
		}
		*count++
		if r.Outcome.Answered() {
			return r, nil
		}
	}
	return r, nil
}

// pathMTU measures the path MTU on the path's first flow, whose 5-tuple
// keeps the probes on that path's load-balanced members, and locates a
// black hole hop by hop.
func (e *engine) pathMTU(ctx context.Context, p *Path, fl probe.Flow) *PathMTU {
	m := &PathMTU{MaxTested: e.opt.MaxSize, State: MTUUnknown}
	lo, upper := e.opt.Size, e.opt.MaxSize
	if upper <= lo {
		m.PMTU, m.State = lo, MTUNotNeeded
		m.Detail = fmt.Sprintf("maximum size %d is not above the probe size", upper)
		return m
	}
	silent := 0 // smallest size that vanished without an ICMP error
	filtered := ""
	local := 0
	next := upper
	for lo < upper {
		size := next
		if size <= lo || size > upper {
			size = lo + (upper-lo+1)/2
		}
		next = 0
		r, err := e.try(ctx, fl, 0, size, &m.Probes)
		if err != nil {
			m.Detail = "MTU search interrupted: " + err.Error()
			return m
		}
		switch r.Outcome {
		case probe.Reply:
			lo = size
		case probe.TooBig:
			if m.SignalledBy == "" || r.MTU < m.SignalledMTU {
				m.SignalledBy, m.SignalledMTU = addrStr(r.From), r.MTU
			}
			upper = size - 1
			if r.MTU > lo && r.MTU < size {
				next = r.MTU
			}
		case probe.LocalTooBig:
			local = r.MTU
			upper = size - 1
			if r.MTU > lo && r.MTU < size {
				next = r.MTU
			}
		case probe.Timeout:
			if silent == 0 || size < silent {
				silent = size
			}
			upper = size - 1
		default:
			filtered = fmt.Sprintf("%s from %s", r.Detail, addrStr(r.From))
			upper = size - 1
		}
	}
	m.PMTU = lo
	switch {
	case silent > 0:
		// Confirm: an isolated loss during the search is not a black hole.
		for k := 0; k < max(1, e.opt.Verify); k++ {
			r, err := e.probe(ctx, fl, 0, silent)
			if err != nil {
				m.Detail = "MTU search interrupted: " + err.Error()
				return m
			}
			m.Probes++
			if r.Outcome.Answered() {
				m.State = MTUUnstable
				m.Detail = fmt.Sprintf("a %d-byte probe was lost once and answered later: loss during the MTU search, path MTU %d may be underestimated", silent, lo)
				return m
			}
		}
		m.State = MTUBlackHole
		m.BlackHole = e.locate(ctx, p, fl, silent, m)
		m.Detail = blackHoleText(m, e.target.String())
	case filtered != "":
		m.State = MTUFiltered
		m.Detail = fmt.Sprintf("packets above %d bytes are rejected with %s instead of fragmentation needed / packet too big", lo, filtered)
	case m.SignalledBy != "":
		m.State = MTUWorking
		m.Detail = fmt.Sprintf("path MTU %d; PMTUD works: %s signals MTU %d", lo, m.SignalledBy, m.SignalledMTU)
		if m.SignalledMTU == 0 {
			m.Detail = fmt.Sprintf("path MTU %d; %s signals fragmentation needed without a next-hop MTU (pre-RFC 1191)", lo, m.SignalledBy)
		}
	case local > 0:
		m.State = MTULocal
		m.Detail = fmt.Sprintf("path MTU %d, limited by the local route/interface MTU %d", lo, local)
	default:
		m.State = MTUNotNeeded
	}
	return m
}

// locate walks the TTLs with oversized probes: the last hop that still
// answers them with time exceeded received them; the first hop that
// answers small probes but not oversized ones never did.
func (e *engine) locate(ctx context.Context, p *Path, fl probe.Flow, size int, m *PathMTU) *Location {
	loc := &Location{Size: size}
	end := p.TargetTTL
	if end == 0 {
		end = maxTTL(p.vec) + 1
	}
	for ttl := 1; ttl < end; ttl++ {
		big, err := e.try(ctx, fl, ttl, size, &m.Probes)
		if err != nil {
			return loc
		}
		if big.Outcome == probe.TimeExceeded {
			loc.AfterTTL, loc.AfterAddr = ttl, addrStr(big.From)
			continue
		}
		small, err := e.try(ctx, fl, ttl, e.opt.Size, &m.Probes)
		if err != nil {
			return loc
		}
		if small.Outcome == probe.TimeExceeded {
			loc.BeforeTTL, loc.BeforeAddr = ttl, addrStr(small.From)
			return loc
		}
		// This hop is silent for every size: keep walking.
	}
	loc.BeforeTTL, loc.BeforeAddr = end, e.target.String()
	if p.TargetTTL == 0 {
		loc.BeforeTTL = 0
	}
	return loc
}

func blackHoleText(m *PathMTU, target string) string {
	l := m.BlackHole
	after := "this host"
	if l.AfterTTL > 0 {
		after = fmt.Sprintf("hop %d (%s)", l.AfterTTL, l.AfterAddr)
	}
	before := "the target"
	switch {
	case l.BeforeAddr != "" && l.BeforeAddr != target:
		before = fmt.Sprintf("hop %d (%s)", l.BeforeTTL, l.BeforeAddr)
	case l.BeforeTTL > 0:
		before = fmt.Sprintf("the target (hop %d)", l.BeforeTTL)
	}
	return fmt.Sprintf("PMTUD black hole: packets of %d bytes vanish without ICMP fragmentation needed / packet too big (path MTU %d); they reach %s but never %s: that device, or a layer-2 segment or tunnel between the two, drops them silently",
		l.Size, m.PMTU, after, before)
}
