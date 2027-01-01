package trace

import (
	"fmt"
	"sort"
	"strings"
)

// labels lists flow labels compactly.
func labels(ls []string) string {
	const show = 6
	if len(ls) <= show {
		return strings.Join(ls, ", ")
	}
	return strings.Join(ls[:show], ", ") + fmt.Sprintf(" and %d more", len(ls)-show)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// analyze turns flows, paths and fan-outs into findings.
func analyze(rep *Report, opt Options) {
	add := func(code string, sev Severity, format string, a ...any) {
		rep.Findings = append(rep.Findings, Finding{Code: code, Severity: sev, Message: fmt.Sprintf(format, a...)})
	}
	var reached, unreached []*Path
	for _, p := range rep.Paths {
		if p.Reached {
			reached = append(reached, p)
		} else {
			unreached = append(unreached, p)
		}
	}

	// Local failures first: they make everything else meaningless.
	errs := map[string][]string{}
	for _, f := range rep.Flows {
		if f != nil && (f.Stop == StopError || f.Stop == StopLocal) {
			errs[f.StopDetail] = append(errs[f.StopDetail], f.Label)
		}
	}
	for _, d := range sortedKeys(errs) {
		add("probe-error", SevUnknown, "%s (%s)", d, plural(len(errs[d]), "flow", "flows"))
	}

	// Rejections, grouped by the hop and message that ended the walk.
	rej := map[string][]string{}
	for _, f := range rep.Flows {
		if f != nil && f.Stop == StopRejected {
			rej[f.StopDetail] = append(rej[f.StopDetail], f.Label)
		}
	}
	for _, d := range sortedKeys(rej) {
		fl := rej[d]
		if len(fl) == len(rep.Flows) {
			add("rejected", SevWarning, "every flow is rejected at %s", d)
		} else {
			add("rejected", SevCritical, "%s are rejected at %s while other flows get through: filtering differs between load-balanced members (%s)",
				plural(len(fl), "flow", "flows"), d, labels(fl))
		}
	}

	// Paths that never reach the target.
	for _, p := range unreached {
		if p.Stop == StopRejected || p.Stop == StopError || p.Stop == StopLocal || p.Stop == StopInterrupted || p.Stop == StopLoop {
			continue
		}
		where := "no hop answered"
		if p.LastTTL > 0 {
			where = fmt.Sprintf("last answer from hop %d (%s)", p.LastTTL, p.LastAddr)
		}
		if len(reached) > 0 {
			other := reached[0]
			reach := "reach it"
			if other.TargetTTL > 0 {
				reach = fmt.Sprintf("reach it in %d hops", other.TargetTTL)
			}
			add("partial-reach", SevCritical,
				"path %d (%s) never reaches the target, %s; path %d and the other reaching paths %s: a dead, filtering or misrouting load-balanced member (flows: %s)",
				p.ID, plural(len(p.members), "flow", "flows"), where, other.ID, reach, labels(p.Flows))
		} else if len(rep.Paths) == 1 || p == unreached[0] {
			hint := "the target may filter the probes (try --method icmp, or --port with another closed UDP port)"
			if rep.Method == "icmp" {
				hint = "the target may filter ICMP echo (try --method udp)"
			}
			if p.LastTTL == 0 && len(rep.Paths) == 1 {
				add("not-reached", SevWarning, "no answer at all on %s: local firewall, no route, or every router silent; %s",
					plural(len(rep.Flows), "flow", "flows"), hint)
			} else {
				add("not-reached", SevWarning, "the target answered no flow (%s); %s", where, hint)
			}
		}
	}

	// Routing loops.
	for _, f := range rep.Flows {
		if f == nil || len(f.LoopAt) == 0 {
			continue
		}
		sev := SevWarning
		if !f.Reached {
			sev = SevCritical
		}
		a := f.known(f.LoopAt[0])
		add("loop", sev, "%s: %s answers at TTL %s with other routers in between: routing loop", f.Label, a, joinInts(f.LoopAt))
		break // one flow is enough to show it; the path lists the others
	}

	// Per-packet load balancing inside one flow.
	ppl := map[int]map[string]bool{}
	for _, f := range rep.Flows {
		if f == nil {
			continue
		}
		for _, h := range f.Hops {
			if len(h.Addrs) > 1 {
				if ppl[h.TTL] == nil {
					ppl[h.TTL] = map[string]bool{}
				}
				for _, a := range h.Addrs {
					ppl[h.TTL][a.Addr] = true
				}
			}
		}
	}
	if len(ppl) > 0 {
		var parts []string
		for _, t := range sortedIntKeys(ppl) {
			parts = append(parts, fmt.Sprintf("hop %d (%s)", t, strings.Join(sortedKeys(ppl[t]), ", ")))
		}
		add("per-packet-lb", SevWarning,
			"probes of one flow got answers from different routers at %s: per-packet load balancing (TCP reordering, jitter) or a routing change during the trace",
			strings.Join(parts, "; "))
	}

	// Load-balancing summary.
	var div []string
	for _, fo := range rep.Fanouts {
		if len(fo.Successors) > 1 {
			from := fmt.Sprintf("hop %d (%s)", fo.TTL, fo.Addr)
			if fo.TTL == 0 {
				from = "this host"
			}
			div = append(div, fmt.Sprintf("%s splits %d-way to %s", from, len(fo.Successors), strings.Join(fo.Successors, " | ")))
		}
	}
	switch {
	case len(rep.Paths) > 1:
		msg := fmt.Sprintf("%d distinct paths over %s", len(rep.Paths), plural(len(rep.Flows), "flow", "flows"))
		if len(div) > 0 {
			msg += ": " + strings.Join(div, "; ")
		}
		lengths := map[int]bool{}
		for _, p := range reached {
			if p.TargetTTL > 0 {
				lengths[p.TargetTTL] = true
			}
		}
		if len(lengths) > 1 {
			msg += fmt.Sprintf("; reaching paths differ in length (%s hops)", joinInts(sortedIntKeys(lengths)))
		}
		add("ecmp", SevInfo, "%s", msg)
	case len(rep.Paths) == 1 && len(rep.Flows) > 1:
		add("ecmp", SevInfo, "a single path for %s: no per-flow load balancing seen (balancers may hash on addresses only; try --method udp/icmp)",
			plural(len(rep.Flows), "flow", "flows"))
	}

	// MDA confidence: vertices crossed by too few flows to rule out
	// one more next hop.
	var weak []string
	for _, fo := range rep.Fanouts {
		if fo.Flows < fo.Needed {
			at := fmt.Sprintf("hop %d (%s)", fo.TTL, fo.Addr)
			if fo.TTL == 0 {
				at = "this host"
			}
			weak = append(weak, fmt.Sprintf("%s: %d of %d flows, %d next hop(s) seen", at, fo.Flows, fo.Needed, len(fo.Successors)))
		}
	}
	if len(weak) > 0 {
		more := ""
		if len(weak) > 3 {
			more = fmt.Sprintf(" (and %d more)", len(weak)-3)
			weak = weak[:3]
		}
		add("mda-confidence", SevInfo, "too few flows to be 95%% sure every next hop was found at %s%s; raise --flows",
			strings.Join(weak, "; "), more)
	}

	// Silent intermediate hops on paths that reach the target: rate
	// limiting or routers that never send time exceeded, not loss.
	missing, total := 0, 0
	for _, p := range reached {
		for _, h := range p.Hops {
			if h.Target {
				continue
			}
			total += h.Sent
			missing += h.Sent - h.Answered
		}
	}
	if missing > 0 && total > 0 {
		add("icmp-rate-limit", SevInfo,
			"%d of %d probes to intermediate hops got no answer although later hops answered: ICMP rate limiting or routers that do not send time exceeded (not forwarding loss)",
			missing, total)
	}

	// Target answer rate and RTT per reaching path.
	type prtt struct {
		id  int
		avg float64
	}
	var rtts []prtt
	for _, p := range reached {
		for _, h := range p.Hops {
			if !h.Target || h.Sent == 0 {
				continue
			}
			if float64(h.Answered) < 0.5*float64(h.Sent) {
				add("target-loss", SevInfo, "path %d: the target answered %d of %d probes (ICMP rate limiting by the target, or loss)", p.ID, h.Answered, h.Sent)
			}
			if h.Answered > 0 {
				rtts = append(rtts, prtt{p.ID, h.RTTAvg})
			}
		}
	}
	if len(rtts) > 1 {
		sort.Slice(rtts, func(i, j int) bool { return rtts[i].avg < rtts[j].avg })
		lo, hi := rtts[0], rtts[len(rtts)-1]
		if hi.avg > 2*lo.avg && hi.avg-lo.avg > 5 {
			add("rtt-imbalance", SevInfo, "path %d is slower than path %d (%.1f ms vs %.1f ms to the target): unequal members behind the same balancer",
				hi.id, lo.id, hi.avg, lo.avg)
		}
	}
}

// analyzeMTU reports the path MTU measurements.
func analyzeMTU(rep *Report) {
	add := func(code string, sev Severity, format string, a ...any) {
		rep.Findings = append(rep.Findings, Finding{Code: code, Severity: sev, Message: fmt.Sprintf(format, a...)})
	}
	pm := map[int][]int{}
	for _, p := range rep.Paths {
		m := p.MTU
		if m == nil {
			continue
		}
		switch m.State {
		case MTUBlackHole:
			add("black-hole", SevCritical, "path %d: %s", p.ID, m.Detail)
		case MTUFiltered:
			add("mtu-filtered", SevWarning, "path %d: %s", p.ID, m.Detail)
		case MTUUnstable:
			add("mtu-unstable", SevInfo, "path %d: %s", p.ID, m.Detail)
		case MTUWorking:
			add("pmtud", SevInfo, "path %d: %s", p.ID, m.Detail)
		case MTULocal:
			add("pmtud", SevInfo, "path %d: %s", p.ID, m.Detail)
		}
		if m.State != MTUUnknown && m.State != MTUUnstable && m.PMTU > 0 {
			pm[m.PMTU] = append(pm[m.PMTU], p.ID)
		}
	}
	if len(pm) > 1 {
		var parts []string
		for _, v := range sortedIntKeys(pm) {
			parts = append(parts, fmt.Sprintf("%d bytes on path %s", v, joinInts(pm[v])))
		}
		add("mtu-mismatch", SevWarning, "path MTU differs between load-balanced paths (%s): the same service works or stalls depending on which member a connection is hashed to",
			strings.Join(parts, ", "))
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedIntKeys[V any](m map[int]V) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = fmt.Sprint(x)
	}
	return strings.Join(s, ", ")
}
