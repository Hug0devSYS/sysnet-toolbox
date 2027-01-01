package trace

import (
	"math"
	"sort"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace/internal/probe"
)

// vector returns the address known at every answered TTL of a flow, the
// target included at TargetTTL.
func vector(f *FlowResult) map[int]string {
	v := map[int]string{}
	for i := range f.Hops {
		if a := f.Hops[i].Addr(); a != "" {
			v[f.Hops[i].TTL] = a
		}
	}
	return v
}

func maxTTL(v map[int]string) int {
	m := 0
	for t := range v {
		m = max(m, t)
	}
	return m
}

// compatible reports whether flow f can belong to path p: every TTL both
// know agrees, and when both reached the target at a known TTL, the longer
// one is silent where the shorter one already had the target (a target
// that rate-limits its answers is then seen one hop "later").
func compatible(p *Path, f *FlowResult, fv map[int]string) bool {
	if p.Reached != f.Reached {
		return false
	}
	pr, fr := p.TargetTTL, f.TargetTTL
	lo := 0
	if p.Reached && pr > 0 && fr > 0 {
		lo = min(pr, fr)
	}
	for t, a := range fv {
		b, ok := p.vec[t]
		if !ok {
			continue
		}
		if lo > 0 && t >= lo {
			continue // checked below
		}
		if a != b {
			return false
		}
	}
	if lo > 0 && pr != fr {
		longer := fv
		if pr > fr {
			longer = p.vec
		}
		for t := lo; t < max(pr, fr); t++ {
			if _, ok := longer[t]; ok {
				return false
			}
		}
	}
	return true
}

// groupPaths assigns every flow to a path and builds the path summaries.
func groupPaths(rep *Report, target string) {
	type cand struct {
		f *FlowResult
		v map[int]string
	}
	var cs []cand
	for _, f := range rep.Flows {
		if f == nil || f.Stop == StopInterrupted && len(f.Hops) == 0 {
			continue
		}
		cs = append(cs, cand{f, vector(f)})
	}
	// Most informative flows first so silent hops of the others are
	// matched against complete walks.
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].f.Reached != cs[j].f.Reached {
			return cs[i].f.Reached
		}
		if (cs[i].f.TargetTTL > 0) != (cs[j].f.TargetTTL > 0) {
			return cs[i].f.TargetTTL > 0
		}
		return len(cs[i].v) > len(cs[j].v)
	})
	var paths []*Path
	for _, c := range cs {
		var into *Path
		for _, p := range paths {
			if compatible(p, c.f, c.v) {
				into = p
				break
			}
		}
		if into == nil {
			into = &Path{Reached: c.f.Reached, TargetTTL: c.f.TargetTTL, vec: map[int]string{}}
			paths = append(paths, into)
		}
		into.members = append(into.members, c.f)
		if c.f.TargetTTL > 0 && (into.TargetTTL == 0 || c.f.TargetTTL < into.TargetTTL) {
			into.TargetTTL = c.f.TargetTTL
		}
		for t, a := range c.v {
			if _, ok := into.vec[t]; !ok {
				into.vec[t] = a
			}
		}
	}
	// Largest paths first, ties by first flow.
	for _, p := range paths {
		sort.Slice(p.members, func(i, j int) bool { return p.members[i].Index < p.members[j].Index })
	}
	sort.SliceStable(paths, func(i, j int) bool {
		if len(paths[i].members) != len(paths[j].members) {
			return len(paths[i].members) > len(paths[j].members)
		}
		return paths[i].members[0].Index < paths[j].members[0].Index
	})
	for i, p := range paths {
		p.ID = i + 1
		buildPath(p, target)
	}
	rep.Paths = paths
}

func buildPath(p *Path, target string) {
	p.Flows, p.FlowKeys = []string{}, []int{}
	stops := map[string]int{}
	for _, f := range p.members {
		f.Path = p.ID
		p.Flows = append(p.Flows, f.Label)
		p.FlowKeys = append(p.FlowKeys, f.Key)
		stops[f.Stop]++
	}
	// The most common stop reason describes the path.
	best := 0
	for s, n := range stops {
		if n > best || n == best && s < p.Stop {
			p.Stop, best = s, n
		}
	}
	end := maxTTL(p.vec)
	if p.Reached && p.TargetTTL > 0 {
		end = p.TargetTTL
	}
	for t := 1; t <= end; t++ {
		h := PathHop{TTL: t, Addr: p.vec[t]}
		var rtts []float64
		others := map[string]bool{}
		for _, f := range p.members {
			o := f.hop(t)
			if o == nil {
				continue
			}
			h.Sent += o.Sent
			h.Answered += o.Answered
			rtts = append(rtts, o.RTTms...)
			for _, a := range o.Addrs {
				if a.Addr != h.Addr {
					others[a.Addr] = true
				}
			}
			if o.Outcome == probe.Unreachable || o.Outcome == probe.TooBig {
				h.Detail = o.Detail
			}
		}
		for a := range others {
			h.Others = append(h.Others, a)
		}
		sort.Strings(h.Others)
		if len(rtts) > 0 {
			h.RTTMin, h.RTTMax = math.Inf(1), math.Inf(-1)
			s := 0.0
			for _, r := range rtts {
				h.RTTMin, h.RTTMax = math.Min(h.RTTMin, r), math.Max(h.RTTMax, r)
				s += r
			}
			h.RTTAvg = math.Round(s/float64(len(rtts))*1000) / 1000
		}
		h.Target = h.Addr == target && p.Reached
		if h.Sent == 0 && h.Addr == "" {
			continue // TTL never probed by any member
		}
		p.Hops = append(p.Hops, h)
	}
	if p.Hops == nil {
		p.Hops = []PathHop{}
	}
	if !p.Reached {
		for i := len(p.Hops) - 1; i >= 0; i-- {
			if p.Hops[i].Addr != "" {
				p.LastTTL, p.LastAddr = p.Hops[i].TTL, p.Hops[i].Addr
				break
			}
		}
	}
}

// MDANeeded is the number of flows that must cross a vertex with k observed
// successors before one more equally likely successor can be ruled out
// with 95% confidence (Veitch et al., Multipath Detection Algorithm):
// the smallest n with (k+1)·(k/(k+1))^n ≤ 0.05.
func MDANeeded(k int) int {
	if k < 1 {
		k = 1
	}
	const alpha = 0.05
	kf := float64(k)
	return int(math.Ceil(math.Log(alpha/(kf+1)) / math.Log(kf/(kf+1))))
}

// fanouts lists every vertex (TTL, address) with the distinct next hops
// its flows continued to. Only pairs of consecutive answered TTLs count.
func fanouts(flows []*FlowResult, target string) []Fanout {
	type key struct {
		ttl  int
		addr string
	}
	succ := map[key]map[string]bool{}
	count := map[key]int{}
	for _, f := range flows {
		if f == nil {
			continue
		}
		v := vector(f)
		if a, ok := v[1]; ok {
			k := key{0, "this host"}
			if succ[k] == nil {
				succ[k] = map[string]bool{}
			}
			succ[k][a] = true
			count[k]++
		}
		for t, a := range v {
			if a == target {
				continue
			}
			b, ok := v[t+1]
			if !ok {
				continue
			}
			k := key{t, a}
			if succ[k] == nil {
				succ[k] = map[string]bool{}
			}
			succ[k][b] = true
			count[k]++
		}
	}
	out := []Fanout{}
	for k, s := range succ {
		fo := Fanout{TTL: k.ttl, Addr: k.addr, Flows: count[k]}
		for a := range s {
			fo.Successors = append(fo.Successors, a)
		}
		sort.Strings(fo.Successors)
		fo.Needed = MDANeeded(len(fo.Successors))
		out = append(out, fo)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TTL != out[j].TTL {
			return out[i].TTL < out[j].TTL
		}
		return out[i].Addr < out[j].Addr
	})
	return out
}
