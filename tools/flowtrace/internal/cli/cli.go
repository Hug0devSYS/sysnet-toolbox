// Package cli implements flowtrace's command line interface.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace/internal/probe"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace/internal/trace"
)

// Version is overridden at build time with -ldflags "-X .../cli.Version=x.y.z".
var Version = "0.1.0"

// Exit codes (Nagios/Icinga compatible).
const (
	ExitOK       = 0
	ExitWarning  = 1
	ExitCritical = 2
	ExitUnknown  = 3
)

const usage = `flowtrace - ECMP-aware path tracing and per-path black-hole location

Usage:
  flowtrace [flags] <host|address> [<host|address>...]
  flowtrace [flags] -f targets.txt

flowtrace traces many flows to each target at once. Every flow keeps one
fixed 5-tuple for all its probes (Paris traceroute), so load balancers
(ECMP, LAG, per-flow hashing) keep it on one member, and different flows
explore the different members. Flows that crossed the same routers are
grouped into paths; flowtrace reports every path, where they split and
merge, paths that never reach the target (a dead or filtering member),
per-packet load balancing and routing loops. With --mtu it measures the
path MTU of every path and locates the hop that silently drops oversized
packets, which a single-flow PMTUD check cannot do.

Probes: --method udp (default) sends UDP datagrams to a closed port with a
fixed source port per flow; --method icmp sends ICMP echo requests with a
fixed identifier and a constant checksum per flow (unprivileged ping
sockets, sysctl net.ipv4.ping_group_range). No root privileges are needed;
the tool only sends probes and never changes the system.

Flags:
`

const exitHelp = `
Exit codes:
  0  OK        every path reaches the target (and no black hole with --mtu)
  1  WARNING   target not reached on any path, per-packet balancing, path MTU differs between paths
  2  CRITICAL  some paths reach the target and others do not, filtering differs between members,
               routing loop, PMTUD black hole on a path
  3  UNKNOWN   usage error, resolution or local failure, interrupted run
`

type config struct {
	json        bool
	targetsFile string
	ipv4, ipv6  bool
	method      string
	port        int
	flows       int
	sportBase   int
	queries     int
	firstTTL    int
	maxTTL      int
	maxGaps     int
	timeout     time.Duration
	rate        float64
	parallel    int
	size        int
	verify      int
	mtu         bool
	max         int
	maxTime     time.Duration
	verbose     bool
	color       string
	version     bool
}

// Deps lets tests replace the network and the kernel.
type Deps struct {
	Resolve    func(ctx context.Context, network, host string) ([]netip.Addr, error)
	NewNetwork func(addr netip.Addr, method probe.Method, port, sportBase int) (probe.Network, error)
	Route      func(addr netip.Addr) (probe.Route, error)
	Sleep      func(ctx context.Context, d time.Duration) error
	Stdin      io.Reader
}

func (d *Deps) fill() {
	if d.Resolve == nil {
		d.Resolve = net.DefaultResolver.LookupNetIP
	}
	if d.NewNetwork == nil {
		d.NewNetwork = probe.New
	}
	if d.Route == nil {
		d.Route = probe.LookupRoute
	}
	if d.Stdin == nil {
		d.Stdin = os.Stdin
	}
}

// Run executes the CLI and returns the process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, deps *Deps) int {
	var cfg config
	fs := flag.NewFlagSet("flowtrace", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&cfg.json, "json", false, "emit a JSON array of reports on stdout")
	fs.StringVar(&cfg.targetsFile, "f", "", "read targets from file, one per line ('-' for stdin; '#' comments)")
	fs.BoolVar(&cfg.ipv4, "4", false, "IPv4 only")
	fs.BoolVar(&cfg.ipv6, "6", false, "IPv6 only")
	fs.StringVar(&cfg.method, "method", "udp", "probe method: udp or icmp")
	fs.IntVar(&cfg.port, "port", 33434, "destination port of UDP probes (should be closed on the target)")
	fs.IntVar(&cfg.flows, "flows", 16, "number of distinct flows (16 rules out a 4th next hop after 3 at 95%, MDA)")
	fs.IntVar(&cfg.sportBase, "sport-base", 0, "pin flow i to source port / echo id BASE+i (default: kernel-chosen)")
	fs.IntVar(&cfg.queries, "queries", 2, "probes per hop and flow")
	fs.IntVar(&cfg.firstTTL, "first-ttl", 1, "first TTL / hop limit")
	fs.IntVar(&cfg.maxTTL, "max-ttl", 30, "largest TTL / hop limit")
	fs.IntVar(&cfg.maxGaps, "max-gaps", 5, "consecutive silent hops before a flow gives up")
	fs.DurationVar(&cfg.timeout, "timeout", time.Second, "wait time for each probe's answer")
	fs.Float64Var(&cfg.rate, "rate", 50, "probes per second over all flows (0 = unpaced; lower it for routers that rate-limit ICMP)")
	fs.IntVar(&cfg.parallel, "parallel", 8, "flows walked concurrently")
	fs.IntVar(&cfg.size, "size", 0, "probe size in bytes, IP header included (default 60 for IPv4, 80 for IPv6)")
	fs.IntVar(&cfg.verify, "verify", 3, "full-TTL probes sent to flows that ended in silence before they count as not reaching the target")
	fs.BoolVar(&cfg.mtu, "mtu", false, "measure the path MTU of every path and locate PMTUD black holes")
	fs.IntVar(&cfg.max, "max", 0, "largest packet size for --mtu (default: outgoing interface MTU)")
	fs.DurationVar(&cfg.maxTime, "max-time", 5*time.Minute, "overall time budget per target and family")
	fs.BoolVar(&cfg.verbose, "v", false, "log every probe to stderr")
	fs.StringVar(&cfg.color, "color", "auto", "colorize text output: auto, always, never")
	fs.BoolVar(&cfg.version, "version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
		fmt.Fprint(stderr, exitHelp)
	}
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUnknown
	}
	if cfg.version {
		fmt.Fprintf(stdout, "flowtrace %s\n", Version)
		return ExitOK
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "flowtrace: "+format+"\n", a...)
		return ExitUnknown
	}
	switch {
	case cfg.ipv4 && cfg.ipv6:
		return fail("-4 and -6 are mutually exclusive")
	case cfg.method != "udp" && cfg.method != "icmp":
		return fail("--method must be udp or icmp")
	case cfg.port < 1 || cfg.port > 65535:
		return fail("--port must be in 1-65535")
	case cfg.flows < 1 || cfg.flows > 256:
		return fail("--flows must be in 1-256")
	case cfg.sportBase < 0 || (cfg.sportBase > 0 && cfg.sportBase < 1024) || cfg.sportBase+cfg.flows-1 > 65535:
		return fail("--sport-base must be 0 or in 1024-%d for %d flows", 65536-cfg.flows, cfg.flows)
	case cfg.queries < 1 || cfg.queries > 10:
		return fail("--queries must be in 1-10")
	case cfg.firstTTL < 1 || cfg.maxTTL > 255 || cfg.firstTTL > cfg.maxTTL:
		return fail("--first-ttl and --max-ttl must satisfy 1 <= first <= max <= 255")
	case cfg.maxGaps < 1:
		return fail("--max-gaps must be at least 1")
	case cfg.timeout <= 0 || cfg.maxTime <= 0 || cfg.parallel <= 0:
		return fail("--timeout, --max-time and --parallel must be positive")
	case cfg.rate < 0:
		return fail("--rate must not be negative")
	case cfg.verify < 0 || cfg.verify > 20:
		return fail("--verify must be in 0-20")
	case cfg.size != 0 && (cfg.size < 36 || cfg.size > 65535):
		return fail("--size must be in 36-65535")
	case cfg.max != 0 && (cfg.max < 68 || cfg.max > 65535):
		return fail("--max must be in 68-65535")
	case cfg.max != 0 && !cfg.mtu:
		return fail("--max only makes sense with --mtu")
	case cfg.color != "auto" && cfg.color != "always" && cfg.color != "never":
		return fail("--color must be auto, always or never")
	}
	if deps == nil {
		deps = &Deps{}
	}
	deps.fill()

	targets := pos
	if cfg.targetsFile != "" {
		var r io.Reader = deps.Stdin
		if cfg.targetsFile != "-" {
			f, err := os.Open(cfg.targetsFile)
			if err != nil {
				return fail("%v", err)
			}
			defer f.Close()
			r = f
		}
		ts, err := readTargets(r)
		if err != nil {
			return fail("%s: %v", cfg.targetsFile, err)
		}
		targets = append(targets, ts...)
	}
	targets, dups := dedupe(targets)
	if len(targets) == 0 {
		return fail("no target given (see --help)")
	}
	if dups > 0 {
		fmt.Fprintf(stderr, "flowtrace: %d duplicate target(s) ignored\n", dups)
	}

	var logMu sync.Mutex
	logf := func(string, ...any) {}
	if cfg.verbose {
		logf = func(f string, a ...any) {
			logMu.Lock()
			defer logMu.Unlock()
			fmt.Fprintf(stderr, f+"\n", a...)
		}
	}

	var reports []*trace.Report
	skipped := 0
	for i, t := range targets {
		if ctx.Err() != nil {
			skipped = len(targets) - i
			break
		}
		reps, notes := runTarget(ctx, t, &cfg, deps, logf)
		for _, n := range notes {
			fmt.Fprintf(stderr, "flowtrace: %s\n", n)
		}
		reports = append(reports, reps...)
	}
	exit := ExitOK
	for _, r := range reports {
		exit = max(exit, exitCode(r.Status))
	}
	if skipped > 0 {
		fmt.Fprintf(stderr, "flowtrace: interrupted, %d target(s) not traced\n", skipped)
		exit = ExitUnknown
	}
	if cfg.json {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if reports == nil {
			reports = []*trace.Report{}
		}
		if err := enc.Encode(reports); err != nil {
			return fail("%v", err)
		}
		return exit
	}
	color := cfg.color == "always" || (cfg.color == "auto" && isTerminal(stdout) && os.Getenv("NO_COLOR") == "")
	for i, r := range reports {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		WriteText(stdout, r, color)
	}
	return exit
}

func exitCode(s trace.Severity) int {
	switch s {
	case trace.SevWarning:
		return ExitWarning
	case trace.SevCritical:
		return ExitCritical
	case trace.SevUnknown:
		return ExitUnknown
	}
	return ExitOK
}

func unknownReport(target, fam, code, msg string) *trace.Report {
	return &trace.Report{Target: target, Family: fam, Status: trace.SevUnknown, Summary: msg,
		Paths: []*trace.Path{}, Fanouts: []trace.Fanout{}, Flows: []*trace.FlowResult{},
		Findings: []trace.Finding{{Code: code, Severity: trace.SevUnknown, Message: msg}}}
}

// runTarget resolves one target and traces one address per family.
func runTarget(ctx context.Context, target string, cfg *config, deps *Deps, logf func(string, ...any)) ([]*trace.Report, []string) {
	network := "ip"
	switch {
	case cfg.ipv4:
		network = "ip4"
	case cfg.ipv6:
		network = "ip6"
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(strings.Trim(target, "[]")); err == nil {
		a = a.Unmap()
		if (cfg.ipv4 && !a.Is4()) || (cfg.ipv6 && !a.Is6()) {
			return []*trace.Report{unknownReport(target, "", "resolve", fmt.Sprintf("%s does not match the requested address family", target))}, nil
		}
		addrs = []netip.Addr{a}
	} else {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		res, err := deps.Resolve(rctx, network, target)
		cancel()
		if err != nil {
			return []*trace.Report{unknownReport(target, "", "resolve", fmt.Sprintf("cannot resolve %s: %v", target, err))}, nil
		}
		var v4, v6 netip.Addr
		for _, a := range res {
			a = a.Unmap()
			if (cfg.ipv4 && !a.Is4()) || (cfg.ipv6 && !a.Is6()) {
				continue
			}
			if a.Is4() && !v4.IsValid() {
				v4 = a
			} else if a.Is6() && !v6.IsValid() {
				v6 = a
			}
		}
		for _, a := range []netip.Addr{v4, v6} {
			if a.IsValid() {
				addrs = append(addrs, a)
			}
		}
		if len(addrs) == 0 {
			return []*trace.Report{unknownReport(target, "", "resolve", fmt.Sprintf("%s has no %s address", target,
				map[string]string{"ip": "IP", "ip4": "IPv4", "ip6": "IPv6"}[network]))}, nil
		}
	}
	explicit := len(addrs) == 1
	var reps []*trace.Report
	var notes []string
	for _, a := range addrs {
		fam := "ipv4"
		if a.Is6() {
			fam = "ipv6"
		}
		rt, err := deps.Route(a)
		if err != nil {
			if !explicit {
				notes = append(notes, fmt.Sprintf("%s: skipping %s (%s): %v", target, fam, a, err))
				continue
			}
			reps = append(reps, unknownReport(target, fam, "route", fmt.Sprintf("%s: %v", a, err)))
			continue
		}
		nw, err := deps.NewNetwork(a, probe.Method(cfg.method), cfg.port, cfg.sportBase)
		if err != nil {
			r := unknownReport(target, fam, "probe-error", err.Error())
			r.Address, r.Method = a.String(), cfg.method
			reps = append(reps, r)
			continue
		}
		size := cfg.size
		if size == 0 {
			size = 60
			if a.Is6() {
				size = 80
			}
		}
		maxSize := cfg.max
		if maxSize == 0 {
			maxSize = rt.IfMTU
			if maxSize == 0 {
				maxSize = 1500
			}
		}
		opt := trace.Options{
			Flows: cfg.flows, Queries: cfg.queries, FirstTTL: cfg.firstTTL, MaxTTL: cfg.maxTTL,
			MaxGaps: cfg.maxGaps, Timeout: cfg.timeout, Rate: cfg.rate, Parallel: cfg.parallel,
			Size: size, Verify: cfg.verify, MTU: cfg.mtu, MaxSize: maxSize, Logf: logf, Sleep: deps.Sleep,
		}
		tctx, cancel := context.WithTimeout(ctx, cfg.maxTime)
		rtc := rt
		reps = append(reps, trace.Run(tctx, target, nw, &rtc, opt))
		cancel()
	}
	if len(reps) == 0 {
		return []*trace.Report{unknownReport(target, "", "route", fmt.Sprintf("no local route to any address of %s", target))}, notes
	}
	return reps, notes
}

// dedupe removes repeated targets (names compared case-insensitively,
// addresses in canonical form), keeping the first occurrence.
func dedupe(targets []string) ([]string, int) {
	seen := map[string]bool{}
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		key := strings.ToLower(strings.TrimSuffix(t, "."))
		if a, err := netip.ParseAddr(strings.Trim(t, "[]")); err == nil {
			key = a.Unmap().String()
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
	}
	return out, len(targets) - len(out)
}

func readTargets(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		out = append(out, strings.Fields(line)...)
	}
	return out, sc.Err()
}

// parseInterleaved allows flags after positional arguments.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
