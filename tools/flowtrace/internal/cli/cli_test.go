package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace/internal/probe"
	sn "github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace/internal/simnet"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace/internal/trace"
)

type lab struct {
	nets    map[string]*sn.Net
	methods []probe.Method
	bases   []int
}

func newLab() *lab { return &lab{nets: map[string]*sn.Net{}} }

func nd(a string) *sn.Node { return &sn.Node{Addr: sn.A(a), Salt: a} }

// diamondTo builds r1 -> {r2a, r2b} -> dst and registers it.
func (l *lab) diamondTo(dst string, deadB bool) *sn.Net {
	d := nd(dst)
	r1, a, b := nd("10.0.1.1"), nd("10.0.2.1"), nd("10.0.3.1")
	if d.Addr.Is6() {
		r1, a, b = nd("2001:db8:1::1"), nd("2001:db8:2::1"), nd("2001:db8:3::1")
	}
	r1.Next = []*sn.Link{{To: a}, {To: b}}
	a.Next = []*sn.Link{{To: d}}
	b.Next = []*sn.Link{{To: d, Dead: deadB}}
	n := &sn.Net{Dst: d.Addr, First: []*sn.Link{{To: r1}}}
	l.nets[dst] = n
	return n
}

func (l *lab) deps() *Deps {
	return &Deps{
		Resolve: func(_ context.Context, network, host string) ([]netip.Addr, error) {
			switch host {
			case "dual.example":
				return []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")}, nil
			case "v4.example":
				return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
			}
			return nil, errors.New("no such host")
		},
		NewNetwork: func(a netip.Addr, m probe.Method, port, base int) (probe.Network, error) {
			l.methods = append(l.methods, m)
			l.bases = append(l.bases, base)
			n, ok := l.nets[a.String()]
			if !ok {
				return nil, errors.New("no lab network for " + a.String())
			}
			n.Meth, n.Port = m, port
			if base > 0 {
				n.KeyBase = base
			}
			return n, nil
		},
		Route: func(a netip.Addr) (probe.Route, error) {
			if a.Is4() {
				return probe.Route{Local: netip.MustParseAddr("10.0.0.2"), Interface: "eth0", IfMTU: 1500}, nil
			}
			return probe.Route{Local: netip.MustParseAddr("2001:db8::2"), Interface: "eth0", IfMTU: 1500}, nil
		},
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
}

func runCLI(t *testing.T, l *lab, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(context.Background(), append([]string{"--timeout", "5ms", "--rate", "0"}, args...), &out, &errb, l.deps())
	return code, out.String(), errb.String()
}

func TestTextOK(t *testing.T) {
	l := newLab()
	l.diamondTo("192.0.2.10", false)
	code, out, _ := runCLI(t, l, "192.0.2.10", "--color", "never")
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{"192.0.2.10 (IPv4, udp/33434, 60 bytes)  OK", "path 1", "path 2", "target reached in 3 hops",
		"load balancing", "hop 1 10.0.1.1 -> 10.0.2.1 | 10.0.3.1  (16 flows)", "from 10.0.0.2 via eth0, interface MTU 1500"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "\033[") {
		t.Fatal("colour codes with --color never")
	}
}

func TestJSONCriticalDeadMember(t *testing.T) {
	l := newLab()
	l.diamondTo("192.0.2.10", true)
	code, out, _ := runCLI(t, l, "--json", "--max-gaps", "2", "--verify", "1", "v4.example")
	if code != ExitCritical {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var reps []trace.Report
	if err := json.Unmarshal([]byte(out), &reps); err != nil {
		t.Fatal(err)
	}
	if len(reps) != 1 || reps[0].Status != trace.SevCritical || len(reps[0].Paths) != 2 || reps[0].Target != "v4.example" {
		t.Fatalf("%+v", reps)
	}
	found := false
	for _, f := range reps[0].Findings {
		found = found || f.Code == "partial-reach"
	}
	if !found {
		t.Fatalf("findings %+v", reps[0].Findings)
	}
}

func TestDualStackAndFamilies(t *testing.T) {
	l := newLab()
	l.diamondTo("192.0.2.10", false)
	l.diamondTo("2001:db8::10", false)
	code, out, _ := runCLI(t, l, "--json", "--flows", "4", "dual.example")
	var reps []trace.Report
	if err := json.Unmarshal([]byte(out), &reps); err != nil {
		t.Fatal(err)
	}
	if code != ExitOK || len(reps) != 2 || reps[0].Family != "ipv4" || reps[1].Family != "ipv6" || reps[1].ProbeSize != 80 {
		t.Fatalf("exit %d: %+v", code, reps)
	}
	code, out, _ = runCLI(t, l, "--json", "--flows", "4", "-6", "dual.example")
	reps = nil
	_ = json.Unmarshal([]byte(out), &reps)
	if code != ExitOK || len(reps) != 1 || reps[0].Family != "ipv6" {
		t.Fatalf("-6: exit %d %+v", code, reps)
	}
	code, _, _ = runCLI(t, l, "-4", "2001:db8::10")
	if code != ExitUnknown {
		t.Fatalf("family mismatch exit %d", code)
	}
}

func TestMethodAndSportBase(t *testing.T) {
	l := newLab()
	l.diamondTo("192.0.2.10", false)
	code, out, _ := runCLI(t, l, "--method", "icmp", "--sport-base", "50000", "--flows", "3", "--json", "192.0.2.10")
	if code != ExitOK || l.methods[0] != probe.MethodICMP || l.bases[0] != 50000 {
		t.Fatalf("exit %d, methods %v, bases %v", code, l.methods, l.bases)
	}
	var reps []trace.Report
	_ = json.Unmarshal([]byte(out), &reps)
	if reps[0].Flows[0].Key != 50000 || reps[0].Flows[2].Key != 50002 || reps[0].DstPort != 0 {
		t.Fatalf("flows %+v", reps[0].Flows)
	}
}

func TestMTUMode(t *testing.T) {
	l := newLab()
	n := l.diamondTo("192.0.2.10", false)
	n.First[0].To.Next[1].To.Next[0].MTU = 1400 // r2b -> dst
	code, out, _ := runCLI(t, l, "--mtu", "--color", "never", "192.0.2.10")
	if code != ExitCritical {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{"path MTU 1400 (black-hole): 1401-byte packets lost between hop 2 and hop 3", "path MTU 1500 (not-needed)", "CRIT black-hole", "WARN mtu-mismatch"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	l := newLab()
	for _, args := range [][]string{
		{},
		{"-4", "-6", "x"},
		{"--method", "tcp", "x"},
		{"--flows", "0", "x"},
		{"--flows", "300", "x"},
		{"--sport-base", "80", "x"},
		{"--sport-base", "65530", "--flows", "16", "x"},
		{"--first-ttl", "5", "--max-ttl", "3", "x"},
		{"--max-ttl", "300", "x"},
		{"--queries", "0", "x"},
		{"--rate", "-1", "x"},
		{"--size", "20", "x"},
		{"--max", "1400", "x"},
		{"--color", "blue", "x"},
		{"--bogus"},
	} {
		if code, _, _ := runCLI(t, l, args...); code != ExitUnknown {
			t.Errorf("%v: exit %d, want %d", args, code, ExitUnknown)
		}
	}
	code, out, _ := runCLI(t, l, "--version")
	if code != ExitOK || !strings.HasPrefix(out, "flowtrace ") {
		t.Fatalf("version: %d %q", code, out)
	}
	var errb bytes.Buffer
	if Run(context.Background(), []string{"-h"}, &bytes.Buffer{}, &errb, l.deps()) != ExitOK || !strings.Contains(errb.String(), "Exit codes") {
		t.Fatal("help")
	}
}

func TestResolveFailureAndNetworkError(t *testing.T) {
	l := newLab()
	code, out, _ := runCLI(t, l, "--json", "nowhere.invalid", "192.0.2.99")
	if code != ExitUnknown {
		t.Fatalf("exit %d", code)
	}
	var reps []trace.Report
	if err := json.Unmarshal([]byte(out), &reps); err != nil || len(reps) != 2 {
		t.Fatalf("%v %s", err, out)
	}
	if reps[0].Findings[0].Code != "resolve" || reps[1].Findings[0].Code != "probe-error" {
		t.Fatalf("%+v", reps)
	}
}

func TestTargetsFileAndDedupe(t *testing.T) {
	l := newLab()
	l.diamondTo("192.0.2.10", false)
	d := l.deps()
	d.Stdin = strings.NewReader("# fleet\n192.0.2.10\n192.0.2.10  # again\n")
	var out, errb bytes.Buffer
	code := Run(context.Background(), []string{"--timeout", "5ms", "--rate", "0", "--flows", "2", "-f", "-", "--json"}, &out, &errb, d)
	if code != ExitOK || !strings.Contains(errb.String(), "1 duplicate target(s) ignored") {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
}

func TestInterruptedBeforeStart(t *testing.T) {
	l := newLab()
	l.diamondTo("192.0.2.10", false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errb bytes.Buffer
	code := Run(ctx, []string{"--json", "192.0.2.10"}, &out, &errb, l.deps())
	if code != ExitUnknown || !strings.Contains(errb.String(), "interrupted") || strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("exit %d out %q err %q", code, out.String(), errb.String())
	}
}

func TestVerboseLog(t *testing.T) {
	l := newLab()
	l.diamondTo("192.0.2.10", false)
	_, _, errs := runCLI(t, l, "-v", "--flows", "1", "192.0.2.10")
	if !strings.Contains(errs, "sport 40000 ttl=1 size=60 -> time-exceeded 10.0.1.1") {
		t.Fatalf("verbose log: %q", errs)
	}
}
