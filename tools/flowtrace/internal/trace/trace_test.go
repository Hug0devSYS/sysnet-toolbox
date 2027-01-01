package trace

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace/internal/probe"
	sn "github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace/internal/simnet"
)

func node(a string) *sn.Node { return &sn.Node{Addr: sn.A(a), Salt: a} }

// diamond: r1 -> {r2a, r2b} -> r3 -> target
func diamond() (*sn.Net, map[string]*sn.Node) {
	n := map[string]*sn.Node{
		"r1": node("10.0.1.1"), "r2a": node("10.0.2.1"), "r2b": node("10.0.3.1"),
		"r3": node("10.0.4.1"), "dst": node("192.0.2.10"),
	}
	n["r1"].Next = []*sn.Link{{To: n["r2a"]}, {To: n["r2b"]}}
	n["r2a"].Next = []*sn.Link{{To: n["r3"]}}
	n["r2b"].Next = []*sn.Link{{To: n["r3"]}}
	n["r3"].Next = []*sn.Link{{To: n["dst"]}}
	return &sn.Net{Dst: n["dst"].Addr, First: []*sn.Link{{To: n["r1"]}}}, n
}

func run(t *testing.T, nw *sn.Net, opt Options) *Report {
	t.Helper()
	if opt.Timeout == 0 {
		opt.Timeout = 10 * time.Millisecond
	}
	return Run(context.Background(), nw.Dst.String(), nw, nil, opt)
}

func find(r *Report, code string) *Finding {
	for i := range r.Findings {
		if r.Findings[i].Code == code {
			return &r.Findings[i]
		}
	}
	return nil
}

func mustFind(t *testing.T, r *Report, code string, sev Severity) *Finding {
	t.Helper()
	f := find(r, code)
	if f == nil {
		t.Fatalf("finding %q missing; findings: %+v", code, r.Findings)
	}
	if f.Severity != sev {
		t.Fatalf("finding %q severity %s, want %s (%s)", code, f.Severity, sev, f.Message)
	}
	return f
}

func TestSinglePath(t *testing.T) {
	dst := node("192.0.2.10")
	first := sn.Chain(node("10.0.1.1"), node("10.0.2.1"), node("10.0.3.1"), dst)
	nw := &sn.Net{Dst: dst.Addr, First: []*sn.Link{first}}
	r := run(t, nw, Options{Flows: 8})
	if r.Status != SevOK || len(r.Paths) != 1 {
		t.Fatalf("status %s, %d paths; findings %+v", r.Status, len(r.Paths), r.Findings)
	}
	p := r.Paths[0]
	if !p.Reached || p.TargetTTL != 4 || len(p.Flows) != 8 {
		t.Fatalf("path %+v", p)
	}
	if got := []string{p.Hops[0].Addr, p.Hops[1].Addr, p.Hops[2].Addr, p.Hops[3].Addr}; strings.Join(got, " ") != "10.0.1.1 10.0.2.1 10.0.3.1 192.0.2.10" {
		t.Fatalf("hops %v", got)
	}
	if !p.Hops[3].Target || p.Hops[3].RTTAvg != 8 {
		t.Fatalf("target hop %+v", p.Hops[3])
	}
	mustFind(t, r, "ecmp", SevInfo)
	if !strings.Contains(r.Summary, "1 path over 8 flows, target reached") {
		t.Fatalf("summary %q", r.Summary)
	}
	if r.ProbesSent != 8*4*2 {
		t.Fatalf("probes sent %d", r.ProbesSent)
	}
}

func TestDiamond(t *testing.T) {
	nw, n := diamond()
	r := run(t, nw, Options{Flows: 16})
	if r.Status != SevOK || len(r.Paths) != 2 {
		t.Fatalf("status %s, %d paths: %+v", r.Status, len(r.Paths), r.Findings)
	}
	if got := r.Paths[0].Hops[1].Addr + " " + r.Paths[1].Hops[1].Addr; got != "10.0.2.1 10.0.3.1" && got != "10.0.3.1 10.0.2.1" {
		t.Fatalf("second hops %q", got)
	}
	if len(r.Paths[0].Flows)+len(r.Paths[1].Flows) != 16 {
		t.Fatal("flows lost in grouping")
	}
	f := mustFind(t, r, "ecmp", SevInfo)
	if !strings.Contains(f.Message, "hop 1 (10.0.1.1) splits 2-way to 10.0.2.1 | 10.0.3.1") {
		t.Fatalf("ecmp message %q", f.Message)
	}
	var fo *Fanout
	for i := range r.Fanouts {
		if r.Fanouts[i].Addr == n["r1"].Addr.String() {
			fo = &r.Fanouts[i]
		}
	}
	if fo == nil || fo.Flows != 16 || fo.Needed != 11 || len(fo.Successors) != 2 {
		t.Fatalf("fanout %+v", fo)
	}
	if find(r, "mda-confidence") != nil {
		t.Fatalf("16 flows are enough for a 2-way split: %+v", r.Findings)
	}
	for _, fl := range r.Flows {
		if fl.Path == 0 {
			t.Fatalf("flow %s not assigned", fl.Label)
		}
	}
}

func TestDeadMember(t *testing.T) {
	nw, n := diamond()
	n["r2b"].Next[0].Dead = true
	r := run(t, nw, Options{Flows: 16, MaxGaps: 3})
	if r.Status != SevCritical {
		t.Fatalf("status %s: %+v", r.Status, r.Findings)
	}
	f := mustFind(t, r, "partial-reach", SevCritical)
	if !strings.Contains(f.Message, "last answer from hop 2 (10.0.3.1)") || !strings.Contains(f.Message, "reach it in 4 hops") {
		t.Fatalf("message %q", f.Message)
	}
	var dead *Path
	for _, p := range r.Paths {
		if !p.Reached {
			dead = p
		}
	}
	if dead == nil || dead.LastAddr != "10.0.3.1" || dead.Stop != StopGaps {
		t.Fatalf("dead path %+v", dead)
	}
	// Each dead flow was verified with full-TTL probes.
	for _, fl := range r.Flows {
		if !fl.Reached && fl.Stop != StopGaps {
			t.Fatalf("flow %+v", fl)
		}
	}
}

func TestRejectingMember(t *testing.T) {
	nw, n := diamond()
	n["r2b"].Reject = 13
	r := run(t, nw, Options{Flows: 16})
	f := mustFind(t, r, "rejected", SevCritical)
	if !strings.Contains(f.Message, "hop 2 (10.0.3.1), which refuses to forward probes: ICMP communication administratively prohibited") {
		t.Fatalf("message %q", f.Message)
	}
	if find(r, "partial-reach") != nil {
		t.Fatal("rejected paths must not also be reported as partial reach")
	}
}

func TestRejectedEverywhere(t *testing.T) {
	nw, n := diamond()
	n["r3"].Reject = 13
	r := run(t, nw, Options{Flows: 8})
	mustFind(t, r, "rejected", SevWarning)
	if r.Status != SevWarning {
		t.Fatalf("status %s", r.Status)
	}
}

func TestPerPacketBalancing(t *testing.T) {
	nw, n := diamond()
	n["r1"].PerPacket = true
	r := run(t, nw, Options{Flows: 4, Queries: 2})
	f := mustFind(t, r, "per-packet-lb", SevWarning)
	if !strings.Contains(f.Message, "hop 2 (10.0.2.1, 10.0.3.1)") {
		t.Fatalf("message %q", f.Message)
	}
}

func TestSilentRouterIsNotLoss(t *testing.T) {
	r2 := node("10.0.2.1")
	r2.Silent = true
	dst := node("192.0.2.10")
	nw := &sn.Net{Dst: dst.Addr, First: []*sn.Link{sn.Chain(node("10.0.1.1"), r2, node("10.0.3.1"), dst)}}
	r := run(t, nw, Options{Flows: 6})
	if r.Status != SevOK || len(r.Paths) != 1 {
		t.Fatalf("status %s paths %d: %+v", r.Status, len(r.Paths), r.Findings)
	}
	mustFind(t, r, "icmp-rate-limit", SevInfo)
	if r.Paths[0].Hops[1].Addr != "" || r.Paths[0].TargetTTL != 4 {
		t.Fatalf("hops %+v", r.Paths[0].Hops)
	}
}

func TestRateLimitedRoutersAndTarget(t *testing.T) {
	// Linux defaults: burst of 6 ICMP errors, then one per second.
	nw, n := diamond()
	for _, k := range []string{"r1", "r2a", "r2b", "r3", "dst"} {
		n[k].Burst, n[k].Refill = 6, time.Second
	}
	nw.Timeout = 300 * time.Millisecond
	r := run(t, nw, Options{Flows: 16, Queries: 2, MaxGaps: 3, Parallel: 1})
	if find(r, "partial-reach") != nil || find(r, "not-reached") != nil {
		t.Fatalf("rate limiting reported as unreachability: %+v", r.Findings)
	}
	for _, p := range r.Paths {
		if !p.Reached {
			t.Fatalf("path %d not reached: %+v", p.ID, p)
		}
	}
	if len(r.Paths) > 2 {
		t.Fatalf("rate-limited hops split the diamond into %d paths", len(r.Paths))
	}
}

func TestLoop(t *testing.T) {
	r2, r3 := node("10.0.2.1"), node("10.0.3.1")
	r2.Next = []*sn.Link{{To: r3}}
	r3.Next = []*sn.Link{{To: r2}}
	r1 := node("10.0.1.1")
	r1.Next = []*sn.Link{{To: r2}}
	nw := &sn.Net{Dst: sn.A("192.0.2.10"), First: []*sn.Link{{To: r1}}}
	r := run(t, nw, Options{Flows: 2, MaxTTL: 20})
	f := mustFind(t, r, "loop", SevCritical)
	if !strings.Contains(f.Message, "10.0.2.1 answers at TTL 2, 4") {
		t.Fatalf("message %q", f.Message)
	}
	if find(r, "not-reached") != nil {
		t.Fatal("a looping path must not get the 'target may filter' hint")
	}
	if r.Flows[0].Stop != StopLoop {
		t.Fatalf("stop %s", r.Flows[0].Stop)
	}
}

func TestTargetSilent(t *testing.T) {
	nw, _ := diamond()
	nw.TargetSilent = true
	r := run(t, nw, Options{Flows: 4, MaxGaps: 2, Verify: 1})
	f := mustFind(t, r, "not-reached", SevWarning)
	if !strings.Contains(f.Message, "last answer from hop 3 (10.0.4.1)") {
		t.Fatalf("message %q", f.Message)
	}
	if find(r, "partial-reach") != nil {
		t.Fatal("no path reaches: this is not a partial reach")
	}
}

func TestNoAnswerAtAll(t *testing.T) {
	dead := &sn.Link{To: node("10.0.1.1"), Dead: true}
	nw := &sn.Net{Dst: sn.A("192.0.2.10"), First: []*sn.Link{dead}}
	r := run(t, nw, Options{Flows: 2, MaxGaps: 2, Verify: 1})
	f := mustFind(t, r, "not-reached", SevWarning)
	if !strings.Contains(f.Message, "no answer at all") {
		t.Fatalf("message %q", f.Message)
	}
}

func TestMDAConfidence(t *testing.T) {
	nw, _ := diamond()
	r := run(t, nw, Options{Flows: 4})
	f := mustFind(t, r, "mda-confidence", SevInfo)
	if !strings.Contains(f.Message, "raise --flows") {
		t.Fatalf("message %q", f.Message)
	}
}

func TestMDANeeded(t *testing.T) {
	for k, want := range map[int]int{1: 6, 2: 11, 3: 16, 4: 21, 5: 27} {
		if got := MDANeeded(k); got != want {
			t.Errorf("MDANeeded(%d) = %d, want %d", k, got, want)
		}
	}
}

func TestBlackHoleOnOneMember(t *testing.T) {
	nw, n := diamond()
	n["r2b"].Next[0].MTU = 1400 // r2b -> r3 drops > 1400 silently
	r := run(t, nw, Options{Flows: 16, MTU: true, MaxSize: 1500, Verify: 1})
	if r.Status != SevCritical {
		t.Fatalf("status %s: %+v", r.Status, r.Findings)
	}
	f := mustFind(t, r, "black-hole", SevCritical)
	if !strings.Contains(f.Message, "packets of 1401 bytes") || !strings.Contains(f.Message, "reach hop 2 (10.0.3.1) but never hop 3 (10.0.4.1)") {
		t.Fatalf("message %q", f.Message)
	}
	mm := mustFind(t, r, "mtu-mismatch", SevWarning)
	if !strings.Contains(mm.Message, "1400 bytes") || !strings.Contains(mm.Message, "1500 bytes") {
		t.Fatalf("mismatch %q", mm.Message)
	}
	for _, p := range r.Paths {
		if p.MTU == nil {
			t.Fatalf("path %d without MTU", p.ID)
		}
		switch p.Hops[1].Addr {
		case "10.0.3.1":
			if p.MTU.State != MTUBlackHole || p.MTU.PMTU != 1400 || p.MTU.BlackHole.AfterTTL != 2 || p.MTU.BlackHole.BeforeTTL != 3 {
				t.Fatalf("bad path MTU %+v %+v", p.MTU, p.MTU.BlackHole)
			}
		case "10.0.2.1":
			if p.MTU.State != MTUNotNeeded || p.MTU.PMTU != 1500 {
				t.Fatalf("good path MTU %+v", p.MTU)
			}
		}
	}
	if !strings.Contains(r.Summary, "PMTUD black hole") {
		t.Fatalf("summary %q", r.Summary)
	}
}

func TestBlackHoleBeforeTarget(t *testing.T) {
	dst := node("192.0.2.10")
	r1 := node("10.0.1.1")
	r1.Next = []*sn.Link{{To: dst, MTU: 1300}}
	nw := &sn.Net{Dst: dst.Addr, First: []*sn.Link{{To: r1}}}
	r := run(t, nw, Options{Flows: 1, MTU: true, MaxSize: 1500})
	f := mustFind(t, r, "black-hole", SevCritical)
	if !strings.Contains(f.Message, "reach hop 1 (10.0.1.1) but never the target (hop 2)") {
		t.Fatalf("message %q", f.Message)
	}
}

func TestPMTUDWorking(t *testing.T) {
	nw, n := diamond()
	n["r3"].Next[0].MTU = 1400
	n["r3"].Next[0].SendPTB = true
	r := run(t, nw, Options{Flows: 8, MTU: true, MaxSize: 1500})
	if r.Status != SevOK {
		t.Fatalf("status %s: %+v", r.Status, r.Findings)
	}
	for _, p := range r.Paths {
		if p.MTU.State != MTUWorking || p.MTU.PMTU != 1400 || p.MTU.SignalledBy != "10.0.4.1" {
			t.Fatalf("path %d MTU %+v", p.ID, p.MTU)
		}
	}
	if find(r, "mtu-mismatch") != nil {
		t.Fatal("same MTU on both paths")
	}
}

func TestLocalMTU(t *testing.T) {
	nw, _ := diamond()
	nw.LocalMTU = 1280
	r := run(t, nw, Options{Flows: 2, MTU: true, MaxSize: 1500})
	if p := r.Paths[0]; p.MTU.State != MTULocal || p.MTU.PMTU != 1280 {
		t.Fatalf("MTU %+v", p.MTU)
	}
}

func TestIPv6(t *testing.T) {
	dst := node("2001:db8::10")
	r1, r2a, r2b := node("2001:db8:1::1"), node("2001:db8:2::1"), node("2001:db8:3::1")
	r1.Next = []*sn.Link{{To: r2a}, {To: r2b}}
	r2a.Next = []*sn.Link{{To: dst}}
	r2b.Next = []*sn.Link{{To: dst}}
	nw := &sn.Net{Dst: dst.Addr, First: []*sn.Link{{To: r1}}}
	r := run(t, nw, Options{Flows: 12})
	if r.Family != "ipv6" || len(r.Paths) != 2 || r.ProbeSize != probe.MinSize(dst.Addr, probe.MethodUDP) {
		t.Fatalf("report %+v", r)
	}
}

func TestInterrupted(t *testing.T) {
	nw, _ := diamond()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := Run(ctx, "x", nw, nil, Options{Flows: 4, Timeout: time.Millisecond})
	if r.Status != SevUnknown {
		t.Fatalf("status %s: %+v", r.Status, r.Findings)
	}
	mustFind(t, r, "interrupted", SevUnknown)
}

func TestCompatibleTargetSeenLater(t *testing.T) {
	// Flow A reaches the target at TTL 3; flow B's answer at TTL 3 was
	// rate limited and it saw the target at TTL 4: same path.
	p := &Path{Reached: true, TargetTTL: 3, vec: map[int]string{1: "a", 2: "b", 3: "t"}}
	b := &FlowResult{Reached: true, TargetTTL: 4}
	if !compatible(p, b, map[int]string{1: "a", 4: "t"}) {
		t.Fatal("silent TTL before the target must be compatible")
	}
	if compatible(p, b, map[int]string{1: "a", 3: "c", 4: "t"}) {
		t.Fatal("a router where the other flow had the target is a longer path")
	}
	if compatible(p, &FlowResult{Reached: true, TargetTTL: 3}, map[int]string{2: "x", 3: "t"}) {
		t.Fatal("different hop 2 must not be compatible")
	}
	if compatible(p, &FlowResult{Reached: false}, map[int]string{1: "a"}) {
		t.Fatal("reached and unreached flows are different paths")
	}
}

func TestPacer(t *testing.T) {
	var slept time.Duration
	sleep := func(_ context.Context, d time.Duration) error { slept += d; return nil }
	p := pacer{interval: 100 * time.Millisecond}
	for i := 0; i < 5; i++ {
		if err := p.wait(context.Background(), sleep); err != nil {
			t.Fatal(err)
		}
	}
	if slept < 350*time.Millisecond {
		t.Fatalf("slept only %s for 5 probes at 10/s", slept)
	}
}

func TestICMPMethodInSim(t *testing.T) {
	nw, _ := diamond()
	nw.Meth = probe.MethodICMP
	r := run(t, nw, Options{Flows: 3})
	if r.Method != "icmp" || r.DstPort != 0 || !strings.HasPrefix(r.Flows[0].Label, "icmp id") {
		t.Fatalf("report %+v", r)
	}
}

func TestReachedBehindSilentRouters(t *testing.T) {
	var ns []*sn.Node
	ns = append(ns, node("10.0.1.1"))
	for _, a := range []string{"10.0.2.1", "10.0.3.1", "10.0.4.1"} {
		n := node(a)
		n.Silent = true
		ns = append(ns, n)
	}
	dst := node("192.0.2.10")
	ns = append(ns, dst)
	nw := &sn.Net{Dst: dst.Addr, First: []*sn.Link{sn.Chain(ns...)}}
	r := run(t, nw, Options{Flows: 6, MaxGaps: 2, Verify: 2})
	if r.Status != SevOK || len(r.Paths) != 1 || !r.Paths[0].Reached || r.Paths[0].TargetTTL != 0 {
		t.Fatalf("status %s paths %+v findings %+v", r.Status, r.Paths, r.Findings)
	}
	for _, f := range r.Flows {
		if f.Stop != StopReachedFull || !strings.Contains(f.StopDetail, "hops silent from TTL 2") {
			t.Fatalf("flow %+v", f)
		}
	}
}
