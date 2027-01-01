// Package trace runs an ECMP-aware traceroute: it walks the TTLs of many
// fixed flows (Paris traceroute), groups the flows into the distinct paths
// the load balancers chose for them, checks that every path reaches the
// target, and optionally measures the path MTU of every path and locates
// the hop that silently drops oversized packets.
package trace

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace/internal/probe"
)

// Severity of a finding; ok < info < warning < critical < unknown.
type Severity string

// Severities.
const (
	SevOK       Severity = "ok"
	SevInfo     Severity = "info"
	SevWarning  Severity = "warning"
	SevCritical Severity = "critical"
	SevUnknown  Severity = "unknown"
)

// Rank orders severities.
func (s Severity) Rank() int {
	switch s {
	case SevInfo:
		return 1
	case SevWarning:
		return 2
	case SevCritical:
		return 3
	case SevUnknown:
		return 4
	}
	return 0
}

// Finding is one diagnostic statement.
type Finding struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// Options control a trace.
type Options struct {
	Flows    int           // number of distinct flows (default 16)
	Queries  int           // probes per hop and flow (default 2)
	FirstTTL int           // default 1
	MaxTTL   int           // default 30
	MaxGaps  int           // consecutive silent hops before a flow gives up (default 5)
	Timeout  time.Duration // per probe (default 1s)
	Rate     float64       // probes per second over all flows (0 = unpaced)
	Parallel int           // flows walked concurrently (default 8)
	Size     int           // probe size in bytes, IP header included (0 = network minimum)
	Verify   int           // extra full-TTL probes for flows that did not reach the target (default 3)
	MTU      bool          // measure the path MTU of every path
	MaxSize  int           // largest size for the MTU search (default 1500)
	Logf     func(format string, a ...any)
	// Sleep waits for d or until ctx is done (tests replace it).
	Sleep func(ctx context.Context, d time.Duration) error
}

func (o *Options) fill(nw probe.Network) {
	if o.Flows <= 0 {
		o.Flows = 16
	}
	if o.Queries <= 0 {
		o.Queries = 2
	}
	if o.FirstTTL <= 0 {
		o.FirstTTL = 1
	}
	if o.MaxTTL <= 0 {
		o.MaxTTL = 30
	}
	if o.MaxGaps <= 0 {
		o.MaxGaps = 5
	}
	if o.Timeout <= 0 {
		o.Timeout = time.Second
	}
	if o.Parallel <= 0 {
		o.Parallel = 8
	}
	if o.Size < nw.MinSize() {
		o.Size = nw.MinSize()
	}
	if o.Verify < 0 {
		o.Verify = 0
	}
	if o.MaxSize <= 0 {
		o.MaxSize = 1500
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.Sleep == nil {
		o.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}

// Answer counts the probes one address answered.
type Answer struct {
	Addr  string `json:"address"`
	Count int    `json:"count"`
}

// HopObs is what one flow saw at one TTL.
type HopObs struct {
	TTL      int           `json:"ttl"`
	Sent     int           `json:"sent"`
	Answered int           `json:"answered"`
	Addrs    []Answer      `json:"addresses,omitempty"`
	RTTms    []float64     `json:"rtt_ms,omitempty"`
	Outcome  probe.Outcome `json:"outcome"`
	Detail   string        `json:"detail,omitempty"`
	MTU      int           `json:"mtu,omitempty"`
}

// Addr returns the address that answered most often ("" if none).
func (h *HopObs) Addr() string {
	best := ""
	n := 0
	for _, a := range h.Addrs {
		if a.Count > n {
			best, n = a.Addr, a.Count
		}
	}
	return best
}

var outcomeRank = map[probe.Outcome]int{
	probe.Timeout: 0, probe.TimeExceeded: 1, probe.TooBig: 2, probe.LocalTooBig: 2, probe.Unreachable: 3, probe.Reply: 4,
}

func (h *HopObs) add(r probe.Result, target netip.Addr) {
	h.Sent++
	if !r.Outcome.Answered() {
		return
	}
	h.Answered++
	from := r.From
	if !from.IsValid() && r.Outcome == probe.Reply {
		from = target
	}
	addr := ""
	if from.IsValid() {
		addr = from.Unmap().String()
	} else {
		addr = "local"
	}
	found := false
	for i := range h.Addrs {
		if h.Addrs[i].Addr == addr {
			h.Addrs[i].Count++
			found = true
		}
	}
	if !found {
		h.Addrs = append(h.Addrs, Answer{Addr: addr, Count: 1})
	}
	h.RTTms = append(h.RTTms, ms(r.RTT))
	if h.Answered == 1 || outcomeRank[r.Outcome] > outcomeRank[h.Outcome] {
		h.Outcome, h.Detail, h.MTU = r.Outcome, r.Detail, r.MTU
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// Flow stop reasons.
const (
	StopReached     = "reached"       // the target answered at TargetTTL
	StopReachedFull = "reached-full"  // silent hops, but full-TTL probes reached the target
	StopRejected    = "rejected"      // an ICMP unreachable ended the walk
	StopGaps        = "silent"        // MaxGaps consecutive silent hops
	StopMaxTTL      = "max-ttl"       // MaxTTL reached without an answer from the target
	StopLoop        = "loop"          // an address kept reappearing
	StopError       = "error"         // local failure
	StopInterrupted = "interrupted"   // context cancelled
	StopLocal       = "local-too-big" // probe larger than the local MTU
)

// FlowResult is the walk of one flow.
type FlowResult struct {
	Index      int      `json:"index"`
	Label      string   `json:"label"`
	Key        int      `json:"key"`
	Hops       []HopObs `json:"hops"`
	Reached    bool     `json:"reached"`
	TargetTTL  int      `json:"target_ttl,omitempty"` // 0 = unknown (reached only with full-TTL probes)
	Stop       string   `json:"stop"`
	StopDetail string   `json:"stop_detail,omitempty"`
	Path       int      `json:"path"`
	LoopAt     []int    `json:"loop_ttls,omitempty"`
}

// known returns the address seen at ttl ("" if silent or not probed).
func (f *FlowResult) known(ttl int) string {
	for i := range f.Hops {
		if f.Hops[i].TTL == ttl {
			return f.Hops[i].Addr()
		}
	}
	return ""
}

func (f *FlowResult) hop(ttl int) *HopObs {
	for i := range f.Hops {
		if f.Hops[i].TTL == ttl {
			return &f.Hops[i]
		}
	}
	return nil
}

// lastKnown returns the highest TTL with an answer (0 if none) and its address.
func (f *FlowResult) lastKnown() (int, string) {
	for i := len(f.Hops) - 1; i >= 0; i-- {
		if a := f.Hops[i].Addr(); a != "" {
			return f.Hops[i].TTL, a
		}
	}
	return 0, ""
}

// PathHop aggregates one TTL of a path.
type PathHop struct {
	TTL      int      `json:"ttl"`
	Addr     string   `json:"address,omitempty"`
	Others   []string `json:"other_addresses,omitempty"` // per-packet balancing within a flow
	Sent     int      `json:"sent"`
	Answered int      `json:"answered"`
	RTTMin   float64  `json:"rtt_min_ms,omitempty"`
	RTTAvg   float64  `json:"rtt_avg_ms,omitempty"`
	RTTMax   float64  `json:"rtt_max_ms,omitempty"`
	Target   bool     `json:"target,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

// Location places a silent drop between two hops.
type Location struct {
	Size       int    `json:"size"`
	AfterTTL   int    `json:"after_ttl"` // last hop the oversized packet reached (0 = this host)
	AfterAddr  string `json:"after_address,omitempty"`
	BeforeTTL  int    `json:"before_ttl"` // first hop it never reached
	BeforeAddr string `json:"before_address,omitempty"`
}

// PathMTU is the MTU measurement of one path.
type PathMTU struct {
	PMTU         int       `json:"pmtu"`
	MaxTested    int       `json:"max_tested"`
	State        string    `json:"state"` // not-needed, working, black-hole, filtered, local, unstable, unknown
	SignalledBy  string    `json:"signalled_by,omitempty"`
	SignalledMTU int       `json:"signalled_mtu,omitempty"`
	BlackHole    *Location `json:"black_hole,omitempty"`
	Detail       string    `json:"detail,omitempty"`
	Probes       int       `json:"probes"`
}

// PMTU states.
const (
	MTUNotNeeded = "not-needed"
	MTUWorking   = "working"
	MTUBlackHole = "black-hole"
	MTUFiltered  = "filtered"
	MTULocal     = "local"
	MTUUnstable  = "unstable"
	MTUUnknown   = "unknown"
)

// Path is a group of flows that followed the same routers.
type Path struct {
	ID        int       `json:"id"`
	Flows     []string  `json:"flows"`
	FlowKeys  []int     `json:"flow_keys"`
	Hops      []PathHop `json:"hops"`
	Reached   bool      `json:"reached"`
	TargetTTL int       `json:"target_ttl,omitempty"`
	LastTTL   int       `json:"last_ttl,omitempty"`
	LastAddr  string    `json:"last_address,omitempty"`
	Stop      string    `json:"stop"`
	MTU       *PathMTU  `json:"mtu,omitempty"`

	members []*FlowResult
	vec     map[int]string
}

// Fanout is a router (or this host) whose flows left towards several next hops.
type Fanout struct {
	TTL        int      `json:"ttl"` // 0 = this host
	Addr       string   `json:"address"`
	Successors []string `json:"successors"`
	Flows      int      `json:"flows"`
	Needed     int      `json:"flows_needed"` // MDA: flows needed to rule out one more successor at 95%
}

// Report is the result of one trace.
type Report struct {
	Target     string        `json:"target"`
	Address    string        `json:"address"`
	Family     string        `json:"family"`
	Method     string        `json:"method"`
	DstPort    int           `json:"dst_port,omitempty"`
	Route      *probe.Route  `json:"route,omitempty"`
	Status     Severity      `json:"status"`
	Summary    string        `json:"summary"`
	FlowsAsked int           `json:"flows_requested"`
	ProbeSize  int           `json:"probe_size"`
	Paths      []*Path       `json:"paths"`
	Fanouts    []Fanout      `json:"fanouts"`
	Findings   []Finding     `json:"findings"`
	Flows      []*FlowResult `json:"flows"`
	ProbesSent int           `json:"probes_sent"`
	DurationMS float64       `json:"duration_ms"`
}

type engine struct {
	nw     probe.Network
	opt    Options
	target netip.Addr
	pace   pacer

	mu     sync.Mutex
	probes int
}

// pacer spaces probes globally at a fixed rate.
type pacer struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

func (p *pacer) wait(ctx context.Context, sleep func(context.Context, time.Duration) error) error {
	if p.interval <= 0 {
		return ctx.Err()
	}
	p.mu.Lock()
	now := time.Now()
	t := p.next
	if t.Before(now) {
		t = now
	}
	p.next = t.Add(p.interval)
	p.mu.Unlock()
	if d := time.Until(t); d > 0 {
		return sleep(ctx, d)
	}
	return ctx.Err()
}

func (e *engine) probe(ctx context.Context, fl probe.Flow, ttl, size int) (probe.Result, error) {
	if err := e.pace.wait(ctx, e.opt.Sleep); err != nil {
		return probe.Result{}, err
	}
	r, err := fl.Probe(ctx, ttl, size, e.opt.Timeout)
	if err != nil {
		return r, err
	}
	e.mu.Lock()
	e.probes++
	e.mu.Unlock()
	// A host answering with another ICMP unreachable than port
	// unreachable (a host firewall's reject) was reached all the same.
	if r.Outcome == probe.Unreachable && probe.SameAddr(r.From, e.target) {
		r.Outcome, r.Detail = probe.Reply, "target rejects the probe: "+r.Detail
	}
	e.opt.Logf("%s ttl=%d size=%d -> %s %s %s (%s)", fl.Label(), ttl, size, r.Outcome, addrStr(r.From), r.Detail, r.RTT.Round(time.Microsecond))
	return r, nil
}

func addrStr(a netip.Addr) string {
	if !a.IsValid() {
		return "-"
	}
	return a.Unmap().String()
}

// Run traces target through nw.
func Run(ctx context.Context, target string, nw probe.Network, rt *probe.Route, opt Options) *Report {
	opt.fill(nw)
	start := time.Now()
	e := &engine{nw: nw, opt: opt, target: nw.Target().Unmap()}
	if opt.Rate > 0 {
		e.pace.interval = time.Duration(float64(time.Second) / opt.Rate)
	}
	fam := "ipv4"
	if e.target.Is6() {
		fam = "ipv6"
	}
	rep := &Report{
		Target: target, Address: e.target.String(), Family: fam, Method: string(nw.Method()),
		DstPort: nw.DstPort(), Route: rt, FlowsAsked: opt.Flows, ProbeSize: opt.Size,
		Paths: []*Path{}, Fanouts: []Fanout{}, Findings: []Finding{}, Flows: []*FlowResult{},
	}

	flows := make([]probe.Flow, 0, opt.Flows)
	defer func() {
		for _, f := range flows {
			_ = f.Close()
		}
	}()
	for i := 0; i < opt.Flows; i++ {
		f, err := nw.Open(i)
		if err != nil {
			rep.Findings = append(rep.Findings, Finding{Code: "flow-error", Severity: SevUnknown,
				Message: fmt.Sprintf("cannot open flow %d: %v", i+1, err)})
			break
		}
		flows = append(flows, f)
	}

	results := make([]*FlowResult, len(flows))
	sem := make(chan struct{}, opt.Parallel)
	var wg sync.WaitGroup
	for i, f := range flows {
		wg.Add(1)
		go func(i int, f probe.Flow) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[i] = &FlowResult{Index: i, Label: f.Label(), Key: f.Key(), Stop: StopInterrupted, Hops: []HopObs{}}
				return
			}
			defer func() { <-sem }()
			results[i] = e.walk(ctx, i, f)
		}(i, f)
	}
	wg.Wait()
	rep.Flows = results

	// Flows that ended in silence get a few full-TTL probes: routers that
	// rate-limit ICMP time exceeded can hide a target that is reachable.
	//
	// Sequential on purpose: verification probes go to the target with the
	// full TTL, and a target that rate-limits its ICMP errors (Linux: a
	// burst of 6, then 1 per second) would drop most of a parallel burst
	// and turn reachable flows into a false "partial reach".
	for i, fr := range results {
		if fr.Reached || (fr.Stop != StopGaps && fr.Stop != StopMaxTTL) || ctx.Err() != nil {
			continue
		}
		e.verify(ctx, flows[i], fr)
	}

	groupPaths(rep, e.target.String())
	rep.Fanouts = fanouts(rep.Flows, e.target.String())
	analyze(rep, opt)

	if opt.MTU && ctx.Err() == nil {
		byIndex := map[int]probe.Flow{}
		for i, f := range flows {
			byIndex[i] = f
		}
		for _, p := range rep.Paths {
			if !p.Reached || ctx.Err() != nil {
				continue
			}
			p.MTU = e.pathMTU(ctx, p, byIndex[p.members[0].Index])
		}
		analyzeMTU(rep)
	}

	if err := ctx.Err(); err != nil {
		msg := "trace interrupted; results are partial"
		if errors.Is(err, context.DeadlineExceeded) {
			msg = "time budget exhausted (--max-time); results are partial"
		}
		rep.Findings = append(rep.Findings, Finding{Code: "interrupted", Severity: SevUnknown, Message: msg})
	}
	finish(rep)
	rep.ProbesSent = e.probes
	rep.DurationMS = ms(time.Since(start))
	return rep
}

// verify sends full-TTL probes on a flow that ended in silence.
func (e *engine) verify(ctx context.Context, fl probe.Flow, fr *FlowResult) {
	for k := 0; k < e.opt.Verify; k++ {
		r, err := e.probe(ctx, fl, e.opt.MaxTTL, e.opt.Size)
		if err != nil {
			return
		}
		if r.Outcome == probe.Reply {
			fr.Reached, fr.TargetTTL, fr.Stop = true, 0, StopReachedFull
			fr.StopDetail = fmt.Sprintf("hops silent from TTL %d, but a probe with TTL %d reached the target", silentFrom(fr), e.opt.MaxTTL)
			return
		}
	}
}

func silentFrom(fr *FlowResult) int {
	t, _ := fr.lastKnown()
	return t + 1
}

// walk probes the TTLs of one flow in order.
func (e *engine) walk(ctx context.Context, idx int, fl probe.Flow) *FlowResult {
	o := e.opt
	fr := &FlowResult{Index: idx, Label: fl.Label(), Key: fl.Key(), Hops: []HopObs{}}
	gaps := 0
	seen := map[string][]int{}
	for ttl := o.FirstTTL; ttl <= o.MaxTTL; ttl++ {
		h := HopObs{TTL: ttl, Outcome: probe.Timeout}
		for q := 0; q < o.Queries; q++ {
			r, err := e.probe(ctx, fl, ttl, e.opt.Size)
			if err != nil {
				if ctx.Err() != nil {
					fr.Stop = StopInterrupted
				} else {
					fr.Stop, fr.StopDetail = StopError, err.Error()
				}
				if h.Sent > 0 {
					fr.Hops = append(fr.Hops, h)
				}
				return fr
			}
			h.add(r, e.target)
		}
		fr.Hops = append(fr.Hops, h)
		switch h.Outcome {
		case probe.Reply:
			fr.Reached, fr.TargetTTL, fr.Stop = true, ttl, StopReached
			return fr
		case probe.Unreachable:
			fr.Stop, fr.StopDetail = StopRejected, rejectText(fr, ttl, h)
			return fr
		case probe.LocalTooBig:
			fr.Stop, fr.StopDetail = StopLocal, h.Detail
			return fr
		case probe.TooBig:
			fr.Stop, fr.StopDetail = StopRejected, fmt.Sprintf("hop %d (%s): %s", ttl, h.Addr(), h.Detail)
			return fr
		case probe.Timeout:
			gaps++
			if gaps >= o.MaxGaps {
				fr.Hops = fr.Hops[:len(fr.Hops)-gaps]
				fr.Stop = StopGaps
				fr.StopDetail = fmt.Sprintf("no answer for TTL %d-%d", ttl-gaps+1, ttl)
				return fr
			}
			continue
		}
		gaps = 0
		a := h.Addr()
		prev := seen[a]
		if len(prev) > 0 && prev[len(prev)-1] < ttl-1 && (len(fr.LoopAt) == 0 || fr.known(fr.LoopAt[0]) == a) {
			fr.LoopAt = append(append([]int{}, prev...), ttl)
			if len(prev) >= 2 {
				fr.Stop = StopLoop
				fr.StopDetail = fmt.Sprintf("%s answers at TTL %s", a, joinInts(fr.LoopAt))
				return fr
			}
		}
		seen[a] = append(prev, ttl)
	}
	// Trailing silent hops say nothing; keep the walk readable.
	if gaps > 0 {
		fr.Hops = fr.Hops[:len(fr.Hops)-gaps]
	}
	fr.Stop = StopMaxTTL
	fr.StopDetail = fmt.Sprintf("target not answering within %d hops", o.MaxTTL)
	return fr
}

// rejectText describes where an ICMP unreachable ended a walk. A router
// that filters in its forwarding path answers probes whose TTL would have
// taken them one hop further, so it appears at its own TTL and the next.
func rejectText(fr *FlowResult, ttl int, h HopObs) string {
	a := h.Addr()
	if prev := fr.known(ttl - 1); prev != "" && prev == a {
		return fmt.Sprintf("hop %d (%s), which refuses to forward probes: %s", ttl-1, a, h.Detail)
	}
	return fmt.Sprintf("hop %d (%s): %s", ttl, a, h.Detail)
}

// finish computes the status and the one-line summary.
func finish(rep *Report) {
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		return rep.Findings[i].Severity.Rank() > rep.Findings[j].Severity.Rank()
	})
	rep.Status = SevOK
	for _, f := range rep.Findings {
		if f.Severity.Rank() > rep.Status.Rank() && f.Severity != SevInfo {
			rep.Status = f.Severity
		}
	}
	reached := 0
	for _, p := range rep.Paths {
		if p.Reached {
			reached++
		}
	}
	switch {
	case len(rep.Paths) == 0:
		rep.Summary = "no flow could be traced"
	case len(rep.Paths) == 1 && reached == 1:
		rep.Summary = fmt.Sprintf("1 path over %d flows, target reached", len(rep.Flows))
	case len(rep.Paths) == 1:
		rep.Summary = fmt.Sprintf("1 path over %d flows, target not reached", len(rep.Flows))
	default:
		rep.Summary = fmt.Sprintf("%d paths over %d flows, target reached on %d of %d", len(rep.Paths), len(rep.Flows), reached, len(rep.Paths))
	}
	for _, p := range rep.Paths {
		if p.MTU != nil && p.MTU.State == MTUBlackHole {
			rep.Summary += ", PMTUD black hole"
			break
		}
	}
}
