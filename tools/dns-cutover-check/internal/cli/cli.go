// Package cli implements dns-cutover-check's command line interface.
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
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/cutover"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/source"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/transport"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/zone"
)

// Version is overridden at build time with -ldflags "-X .../cli.Version=x.y.z".
var Version = "0.1.0"

const usage = `dns-cutover-check - pre-flight check before moving a DNS zone to new
authoritative servers (new DNS provider, new primary/secondaries)

Usage:
  dns-cutover-check --old SERVERS --new SERVERS [source] [flags] <zone>

Every name and type of the zone is asked to every old and every new server
(non-recursive queries) and the answers are compared the way a resolver
would see them after the delegation is switched: missing or different
RRsets, NXDOMAIN/NODATA changes, CNAME flattening, TTLs, wildcard
behaviour (random-name probes), delegations to child zones, SOA and apex
NS, and the DNSSEC transition (DS at the parent against the new DNSKEYs,
signatures, multi-signer key cross-publication).

SERVERS is a comma-separated list (the flags can be repeated) of host
names or addresses, with an optional port: ns1.example.net, 192.0.2.53,
[2001:db8::53]:5353. Host names are resolved with the system resolver and
every address is checked.

Source of the names to compare (one of):
  --zone-file FILE   zone file as imported into the new provider
  --axfr             zone transfer from the first old server (or --axfr-from)
  --names FILE       "name [TYPE...]" per line (relative to the zone, @ = apex)
Without a source only the apex, www and _dmarc are compared.

Flags:
`

const exitHelp = `
Exit codes:
  0  OK        no difference clients would notice
  1  WARNING   differences that change behaviour without breaking it (TTLs,
               CNAME flattening, extra records, apex NS, serial drift)
  2  CRITICAL  switching now breaks something: missing or different
               records, a new server not serving the zone, DNSSEC chain
               broken by the switch
  3  UNKNOWN   usage error, unreadable source, AXFR refused, no old server
               answering, or the --deadline expired

Only DNS queries are sent: to the servers given, the parent zone's servers
and the recursive resolver. Nothing is changed anywhere.
`

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

// Exit codes.
const (
	ExitOK       = 0
	ExitWarning  = 1
	ExitCritical = 2
	ExitUnknown  = 3
)

// Env holds what Run needs from the outside world (replaced in tests).
type Env struct {
	// Ctx is cancelled on SIGINT/SIGTERM; nil means context.Background().
	Ctx            context.Context
	Stdout, Stderr io.Writer
	Exchanger      transport.Exchanger
	// AXFR performs a zone transfer; nil uses the network.
	AXFR func(ctx context.Context, server netip.AddrPort, zone string) ([]dnswire.RR, error)
	// LookupHost resolves a server host name; nil uses the system resolver.
	LookupHost func(ctx context.Context, host string) ([]netip.Addr, error)
	// ResolvConf is read for the default recursive resolver.
	ResolvConf string
	FS         zone.FS
	Now        func() time.Time
	ProbeLabel string
}

type config struct {
	old, new, parents            listFlag
	zoneFile, names, axfrFrom    string
	axfr, noParent, jsonOut      bool
	resolver, minSev             string
	only4, only6, list, version  bool
	timeout, deadline            time.Duration
	retries, concurrency, maxPer int
	rate                         float64
}

// Run executes the CLI and returns the exit code.
func Run(args []string, env Env) int {
	if env.Stdout == nil {
		env.Stdout = os.Stdout
	}
	if env.Stderr == nil {
		env.Stderr = os.Stderr
	}
	stderr := env.Stderr
	var cfg config
	fs := flag.NewFlagSet("dns-cutover-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Var(&cfg.old, "old", "current authoritative servers (comma-separated, repeatable)")
	fs.Var(&cfg.new, "new", "future authoritative servers (comma-separated, repeatable)")
	fs.StringVar(&cfg.zoneFile, "zone-file", "", "zone file giving the names to compare")
	fs.BoolVar(&cfg.axfr, "axfr", false, "read the names with a zone transfer (AXFR over TCP)")
	fs.StringVar(&cfg.axfrFrom, "axfr-from", "", "server for --axfr (default: first old server)")
	fs.StringVar(&cfg.names, "names", "", `file of names to compare ("name [TYPE...]" per line)`)
	fs.StringVar(&cfg.resolver, "resolver", "", "recursive resolver used to find the parent zone's servers (default: first nameserver of /etc/resolv.conf)")
	fs.Var(&cfg.parents, "parent-server", "query this parent-zone server directly instead of using the resolver (repeatable)")
	fs.BoolVar(&cfg.noParent, "no-parent", false, "skip the parent zone (current delegation and DS checks)")
	fs.BoolVar(&cfg.only4, "4", false, "use only the IPv4 addresses of the servers")
	fs.BoolVar(&cfg.only6, "6", false, "use only the IPv6 addresses of the servers")
	fs.DurationVar(&cfg.timeout, "timeout", 3*time.Second, "timeout of each query attempt")
	fs.IntVar(&cfg.retries, "retries", 1, "extra UDP attempts after a timeout")
	fs.DurationVar(&cfg.deadline, "deadline", 15*time.Minute, "overall time limit (exit 3 when exceeded)")
	fs.IntVar(&cfg.concurrency, "concurrency", 8, "names compared in parallel")
	fs.Float64Var(&cfg.rate, "rate", 100, "maximum queries per second over all servers (0: unlimited)")
	fs.BoolVar(&cfg.jsonOut, "json", false, "JSON output")
	fs.StringVar(&cfg.minSev, "min-severity", "info", "lowest severity shown in text output: info, warning or critical (exit code unchanged)")
	fs.IntVar(&cfg.maxPer, "max-per-check", 20, "findings shown per check in text output (0: all; JSON always has all)")
	fs.BoolVar(&cfg.list, "list-checks", false, "list check IDs and exit")
	fs.BoolVar(&cfg.version, "version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
		fmt.Fprint(stderr, exitHelp)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUnknown
	}
	if cfg.version {
		fmt.Fprintln(env.Stdout, "dns-cutover-check", Version)
		return ExitOK
	}
	if cfg.list {
		for _, c := range cutover.Checks {
			fmt.Fprintf(env.Stdout, "%-24s %-8s %s\n", c.ID, c.Severity, c.Description)
		}
		return ExitOK
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "dns-cutover-check: "+format+"\n", a...)
		return ExitUnknown
	}
	if fs.NArg() != 1 {
		return fail("exactly one zone name is required (see --help)")
	}
	zoneName := fs.Arg(0)
	if err := dnswire.ValidateName(zoneName); err != nil {
		return fail("zone %q: %v", zoneName, err)
	}
	zoneName = dnswire.CanonicalName(zoneName)
	if len(cfg.old) == 0 || len(cfg.new) == 0 {
		return fail("--old and --new are both required")
	}
	if cfg.only4 && cfg.only6 {
		return fail("-4 and -6 are mutually exclusive")
	}
	nsrc := 0
	for _, b := range []bool{cfg.zoneFile != "", cfg.axfr, cfg.names != ""} {
		if b {
			nsrc++
		}
	}
	if nsrc > 1 {
		return fail("--zone-file, --axfr and --names are mutually exclusive")
	}
	if cfg.axfrFrom != "" && !cfg.axfr {
		return fail("--axfr-from needs --axfr")
	}
	minSev, err := cutover.ParseSeverity(cfg.minSev)
	if err != nil {
		return fail("%v", err)
	}
	if cfg.concurrency < 1 || cfg.concurrency > 256 {
		return fail("--concurrency must be between 1 and 256")
	}
	if cfg.rate < 0 || cfg.timeout <= 0 || cfg.retries < 0 || cfg.deadline <= 0 {
		return fail("--rate, --timeout, --retries and --deadline must be positive")
	}

	if env.Ctx == nil {
		env.Ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(env.Ctx, cfg.deadline)
	defer cancel()
	netx := &transport.Net{Timeout: cfg.timeout, Retries: cfg.retries}
	if env.Exchanger == nil {
		env.Exchanger = netx
	}
	if env.AXFR == nil {
		env.AXFR = func(ctx context.Context, s netip.AddrPort, z string) ([]dnswire.RR, error) {
			return netx.AXFR(ctx, s, z, 0)
		}
	}
	if env.LookupHost == nil {
		env.LookupHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
			lctx, c := context.WithTimeout(ctx, 2*cfg.timeout)
			defer c()
			return net.DefaultResolver.LookupNetIP(lctx, "ip", host)
		}
	}
	family := func(a netip.Addr) bool {
		return !(cfg.only4 && !a.Unmap().Is4()) && !(cfg.only6 && a.Unmap().Is4())
	}
	oldSrv, err := resolveServers(ctx, cfg.old, env.LookupHost, family)
	if err != nil {
		return fail("--old: %v", err)
	}
	newSrv, err := resolveServers(ctx, cfg.new, env.LookupHost, family)
	if err != nil {
		return fail("--new: %v", err)
	}

	// Names to compare.
	var entries []cutover.Entry
	src := "defaults (apex, www, _dmarc)"
	switch {
	case cfg.zoneFile != "":
		entries, err = source.ZoneFile(cfg.zoneFile, zoneName, env.FS)
		if err != nil {
			return fail("--zone-file: %v", err)
		}
		src = "zone file " + cfg.zoneFile
	case cfg.names != "":
		f, err := os.Open(cfg.names)
		if err != nil {
			return fail("--names: %v", err)
		}
		entries, err = source.Names(f, zoneName)
		f.Close()
		if err != nil {
			return fail("--names %s: %v", cfg.names, err)
		}
		src = "names file " + cfg.names
	case cfg.axfr:
		from := oldSrv[0].Addr
		if cfg.axfrFrom != "" {
			s, err := resolveServers(ctx, listFlag{cfg.axfrFrom}, env.LookupHost, family)
			if err != nil {
				return fail("--axfr-from: %v", err)
			}
			from = s[0].Addr
		}
		rrs, err := env.AXFR(ctx, from, zoneName)
		if err != nil {
			return fail("AXFR of %s from %s: %v (use --zone-file or --names if transfers are not allowed)", zoneName, from, err)
		}
		entries = source.FromRRs(rrs)
		src = fmt.Sprintf("AXFR from %s (%d records)", from, len(rrs))
	default:
		entries = cutover.DefaultEntries(zoneName)
	}

	run := cutover.Config{Zone: zoneName, Old: oldSrv, New: newSrv, Plan: cutover.BuildPlan(zoneName, entries), Source: src,
		NoParent: cfg.noParent, Exchanger: env.Exchanger, Concurrency: cfg.concurrency, Rate: cfg.rate,
		Now: env.Now, ProbeLabel: env.ProbeLabel}
	for _, p := range cfg.parents {
		ap, err := parseAddrPort(p)
		if err != nil {
			return fail("--parent-server %q: %v (give an address)", p, err)
		}
		run.ParentServers = append(run.ParentServers, ap)
	}
	if !cfg.noParent && len(run.ParentServers) == 0 {
		r := cfg.resolver
		if r == "" {
			r = firstNameserver(env.ResolvConf)
		}
		if r != "" {
			ap, err := parseAddrPort(r)
			if err != nil {
				return fail("--resolver %q: %v", r, err)
			}
			run.Resolver = &ap
		}
	}

	rep, err := cutover.Run(ctx, run)
	if err != nil {
		if rep != nil && cfg.jsonOut {
			writeJSON(env.Stdout, rep, err)
		} else if rep != nil {
			renderText(env.Stdout, rep, minSev, cfg.maxPer)
		}
		return fail("%v", err)
	}
	if cfg.jsonOut {
		writeJSON(env.Stdout, rep, nil)
	} else {
		renderText(env.Stdout, rep, minSev, cfg.maxPer)
	}
	switch rep.Status {
	case "CRITICAL":
		return ExitCritical
	case "WARNING":
		return ExitWarning
	}
	return ExitOK
}

func parseAddrPort(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, nil
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(a, 53), nil
}

// resolveServers turns "host[:port]" or "addr" specs into servers.
func resolveServers(ctx context.Context, specs []string, lookup func(context.Context, string) ([]netip.Addr, error), keep func(netip.Addr) bool) ([]cutover.Server, error) {
	var out []cutover.Server
	seen := map[netip.AddrPort]bool{}
	for _, spec := range specs {
		if ap, err := parseAddrPort(spec); err == nil {
			if !seen[ap] && keep(ap.Addr()) {
				seen[ap] = true
				label := ap.String()
				if ap.Port() == 53 {
					label = ap.Addr().String()
				}
				out = append(out, cutover.Server{Label: label, Addr: ap})
			}
			continue
		}
		host, port := spec, uint16(53)
		if h, p, err := net.SplitHostPort(spec); err == nil {
			n, err := strconv.ParseUint(p, 10, 16)
			if err != nil || n == 0 {
				return nil, fmt.Errorf("%q: bad port", spec)
			}
			host, port = h, uint16(n)
		}
		if err := dnswire.ValidateName(host); err != nil || strings.Trim(host, ".") == "" {
			return nil, fmt.Errorf("%q: not an address or host name", spec)
		}
		addrs, err := lookup(ctx, strings.TrimSuffix(host, "."))
		if err != nil {
			return nil, fmt.Errorf("%s: %v", host, err)
		}
		sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
		kept := 0
		for _, a := range addrs {
			ap := netip.AddrPortFrom(a.Unmap(), port)
			if seen[ap] || !keep(ap.Addr()) {
				continue
			}
			seen[ap] = true
			kept++
			label := fmt.Sprintf("%s (%s)", strings.TrimSuffix(dnswire.CanonicalName(host), "."), ap.Addr())
			if port != 53 {
				label = fmt.Sprintf("%s (%s)", strings.TrimSuffix(dnswire.CanonicalName(host), "."), ap)
			}
			out = append(out, cutover.Server{Label: label, Host: dnswire.CanonicalName(host), Addr: ap})
		}
		if kept == 0 {
			return nil, fmt.Errorf("%s: no usable address", host)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no usable server address")
	}
	return out, nil
}

func firstNameserver(path string) string {
	if path == "" {
		path = "/etc/resolv.conf"
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) >= 2 && fl[0] == "nameserver" {
			a := fl[1]
			if i := strings.IndexByte(a, '%'); i >= 0 { // fe80::1%eth0
				a = a[:i]
			}
			if _, err := netip.ParseAddr(a); err == nil {
				return a
			}
		}
	}
	return ""
}

func writeJSON(w io.Writer, rep *cutover.Report, err error) {
	out := struct {
		*cutover.Report
		Version string `json:"version"`
		Error   string `json:"error,omitempty"`
	}{Report: rep, Version: Version}
	if err != nil {
		out.Error, out.Status = err.Error(), "UNKNOWN"
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}
