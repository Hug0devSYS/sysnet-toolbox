// Package cli implements ssh-hostkey-audit's command line interface.
package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/audit"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/baseline"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/knownhosts"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/scan"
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

const usage = `ssh-hostkey-audit - inventory SSH host keys and algorithms across a fleet

Usage:
  ssh-hostkey-audit [flags] <host[:port]> [<host[:port]>...]
  ssh-hostkey-audit [flags] --file hosts.txt

Pre-authentication only: for every server, one connection reads the
identification string and the KEXINIT algorithm lists, then one key
exchange per host key type collects each key and verifies the server's
signature over the exchange hash. No authentication is attempted and no
session keys are ever derived; each connection ends with DISCONNECT.

Flags:
`

const exitHelp = `
Exit codes:
  0  OK        nothing above informational
  1  WARNING   weak-but-tolerated algorithms, RSA < --min-rsa-bits, host not
               in known_hosts, certificate expiring soon, shared keys, ...
  2  CRITICAL  broken algorithms (DSA, group1, 3DES, RC4, MD5, ...), RSA <
               2048, invalid signature, HOST KEY CHANGED, revoked key,
               expired or invalid host certificate
  3  UNKNOWN   usage error, or a server could not be scanned and nothing is
               critical

Checks (for --ignore): ` + "{CHECKS}" + `
`

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			*l = append(*l, s)
		}
	}
	return nil
}

type config struct {
	json           bool
	file           string
	port           int
	timeout        time.Duration
	maxTime        time.Duration
	concurrency    int
	quick          bool
	delay          time.Duration
	allAddresses   bool
	family         string
	knownHosts     listFlag
	baselinePath   string
	updateBaseline bool
	acceptChanged  bool
	writeKnown     string
	hashKnown      bool
	minRSA         int
	certWarn       string
	requirePQ      bool
	allow          listFlag
	ignore         listFlag
	verbose        bool
	version        bool
}

// Deps lets tests replace the network and the clock.
type Deps struct {
	Dial   scan.DialFunc
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	Now    func() time.Time
}

// Run executes the CLI and returns the exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, deps *Deps) int {
	if deps == nil {
		deps = &Deps{}
	}
	var cfg config
	fs := flag.NewFlagSet("ssh-hostkey-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&cfg.json, "json", false, "emit a JSON array of reports on stdout")
	fs.StringVar(&cfg.file, "file", "", "read targets from a file (one per line, # comments; - for stdin)")
	fs.IntVar(&cfg.port, "port", 22, "default port for targets without one")
	fs.DurationVar(&cfg.timeout, "timeout", 10*time.Second, "timeout per connection (connect + handshake)")
	fs.DurationVar(&cfg.maxTime, "max-time", 10*time.Minute, "overall time budget")
	fs.IntVar(&cfg.concurrency, "concurrency", 16, "servers scanned in parallel")
	fs.BoolVar(&cfg.quick, "quick", false, "one connection per server: algorithm lists and the preferred host key only")
	fs.DurationVar(&cfg.delay, "delay", 0, "pause between two connections to the same server (MaxStartups, fail2ban)")
	fs.BoolVar(&cfg.allAddresses, "all-addresses", false, "scan every address a name resolves to and compare their keys")
	fs.StringVar(&cfg.family, "family", "any", "address family for names: any, 4 or 6")
	fs.Var(&cfg.knownHosts, "known-hosts", "compare with an OpenSSH known_hosts file (repeatable)")
	fs.StringVar(&cfg.baselinePath, "baseline", "", "compare with a JSON baseline of previously seen keys")
	fs.BoolVar(&cfg.updateBaseline, "update-baseline", false, "record the keys seen in this run into --baseline (created if missing)")
	fs.BoolVar(&cfg.acceptChanged, "accept-changed", false, "with --update-baseline, also record keys that changed (otherwise those hosts keep their old entry)")
	fs.StringVar(&cfg.writeKnown, "write-known-hosts", "", "write the verified plain host keys in known_hosts format to this file")
	fs.BoolVar(&cfg.hashKnown, "hash", false, "hash host names in --write-known-hosts output (like ssh-keyscan -H)")
	fs.IntVar(&cfg.minRSA, "min-rsa-bits", 3072, "RSA keys below this size are a warning (below 2048: critical)")
	fs.StringVar(&cfg.certWarn, "cert-warn", "30d", "warn when a host certificate expires within this duration (e.g. 14d, 72h)")
	fs.BoolVar(&cfg.requirePQ, "require-pq", false, "a server without post-quantum key exchange is a warning")
	fs.Var(&cfg.allow, "allow", "algorithm names accepted by local policy (repeatable or comma-separated)")
	fs.Var(&cfg.ignore, "ignore", "checks whose findings are dropped (repeatable or comma-separated)")
	fs.BoolVar(&cfg.verbose, "v", false, "log progress to stderr")
	fs.BoolVar(&cfg.version, "version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
		fmt.Fprint(stderr, strings.Replace(exitHelp, "{CHECKS}", strings.Join(audit.Checks, ", "), 1))
	}
	rawTargets, err := parseInterleaved(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUnknown
	}
	if cfg.version {
		fmt.Fprintf(stdout, "ssh-hostkey-audit %s\n", Version)
		return ExitOK
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "ssh-hostkey-audit: "+format+"\n", a...)
		return ExitUnknown
	}
	if cfg.port < 1 || cfg.port > 65535 {
		return fail("--port must be between 1 and 65535")
	}
	if cfg.timeout <= 0 || cfg.maxTime <= 0 {
		return fail("--timeout and --max-time must be positive")
	}
	if cfg.delay < 0 {
		return fail("--delay must not be negative")
	}
	if cfg.concurrency < 1 || cfg.concurrency > 1024 {
		return fail("--concurrency must be between 1 and 1024")
	}
	if cfg.minRSA < 1024 || cfg.minRSA > 16384 {
		return fail("--min-rsa-bits must be between 1024 and 16384")
	}
	if cfg.family != "any" && cfg.family != "4" && cfg.family != "6" {
		return fail("--family must be any, 4 or 6")
	}
	certWarn, err := parseDays(cfg.certWarn)
	if err != nil {
		return fail("--cert-warn: %v", err)
	}
	if cfg.updateBaseline && cfg.baselinePath == "" {
		return fail("--update-baseline needs --baseline FILE")
	}
	if cfg.acceptChanged && !cfg.updateBaseline {
		return fail("--accept-changed only makes sense with --update-baseline")
	}
	if cfg.hashKnown && cfg.writeKnown == "" {
		return fail("--hash only applies to --write-known-hosts")
	}
	ignore := map[string]bool{}
	for _, c := range cfg.ignore {
		if !contains(audit.Checks, c) {
			return fail("--ignore: unknown check %q (known: %s)", c, strings.Join(audit.Checks, ", "))
		}
		ignore[c] = true
	}
	allow := map[string]bool{}
	for _, a := range cfg.allow {
		allow[a] = true
	}
	if cfg.file != "" {
		more, err := readTargets(cfg.file)
		if err != nil {
			return fail("%v", err)
		}
		rawTargets = append(rawTargets, more...)
	}
	if len(rawTargets) == 0 {
		return fail("missing target (see --help)")
	}
	var targets []scan.Target
	seen := map[string]bool{}
	for _, s := range rawTargets {
		t, err := scan.ParseTarget(s, cfg.port)
		if err != nil {
			return fail("%v", err)
		}
		if !seen[t.String()] {
			seen[t.String()] = true
			targets = append(targets, t)
		}
	}

	opts := audit.Options{
		MinRSABits: cfg.minRSA, CertWarn: certWarn, RequirePQ: cfg.requirePQ,
		Allow: allow, Ignore: ignore, Quick: cfg.quick,
	}
	if len(cfg.knownHosts) > 0 {
		db, err := knownhosts.LoadFiles(cfg.knownHosts)
		if err != nil {
			return fail("--known-hosts: %v", err)
		}
		for _, w := range db.Warnings {
			fmt.Fprintf(stderr, "ssh-hostkey-audit: warning: %s\n", w)
		}
		opts.KnownHosts = db
	}
	var base *baseline.File
	if cfg.baselinePath != "" {
		if cfg.updateBaseline {
			base, err = baseline.LoadOrNew(cfg.baselinePath)
		} else {
			base, err = baseline.Load(cfg.baselinePath)
		}
		if err != nil {
			return fail("--baseline: %v", err)
		}
		opts.Baseline = base
	}
	// Fail early on unwritable outputs rather than after a long scan.
	for _, p := range []string{cfg.writeKnown, map[bool]string{true: cfg.baselinePath}[cfg.updateBaseline]} {
		if p == "" {
			continue
		}
		if err := checkWritableDir(p); err != nil {
			return fail("%v", err)
		}
	}

	now := time.Now
	if deps.Now != nil {
		now = deps.Now
	}
	runCtx, cancel := context.WithTimeout(ctx, cfg.maxTime)
	defer cancel()
	results := scanAll(runCtx, targets, cfg, deps, stderr)
	opts.Now = now()
	reports := audit.Analyze(results, opts)

	if cfg.json {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(reports); err != nil {
			return fail("%v", err)
		}
	} else {
		renderText(stdout, reports)
	}

	code := exitCode(reports)
	if ctx.Err() != nil || runCtx.Err() != nil {
		fmt.Fprintln(stderr, "ssh-hostkey-audit: interrupted or --max-time reached; results are partial")
		if code < ExitUnknown && code != ExitCritical {
			code = ExitUnknown
		}
	}
	if cfg.writeKnown != "" {
		if err := writeKnownHosts(cfg.writeKnown, reports, cfg.hashKnown); err != nil {
			fmt.Fprintf(stderr, "ssh-hostkey-audit: --write-known-hosts: %v\n", err)
			code = max(code, ExitUnknown)
		}
	}
	if cfg.updateBaseline {
		n, skipped := updateBaseline(base, reports, cfg.acceptChanged, cfg.quick, opts.Now)
		for _, s := range skipped {
			fmt.Fprintf(stderr, "ssh-hostkey-audit: baseline: %s kept its previous keys (key changed; review, then use --accept-changed)\n", s)
		}
		if err := base.Save(cfg.baselinePath); err != nil {
			fmt.Fprintf(stderr, "ssh-hostkey-audit: --baseline: %v\n", err)
			code = max(code, ExitUnknown)
		} else if cfg.verbose {
			fmt.Fprintf(stderr, "ssh-hostkey-audit: baseline: %d host(s) recorded in %s\n", n, cfg.baselinePath)
		}
	}
	return code
}

func exitCode(reports []*audit.Report) int {
	var all []finding.Finding
	for _, r := range reports {
		all = append(all, finding.Finding{Severity: r.Status})
	}
	return finding.ExitCode(finding.Status(all))
}

func scanAll(ctx context.Context, targets []scan.Target, cfg config, deps *Deps, stderr io.Writer) [][]*scan.Result {
	results := make([][]*scan.Result, len(targets))
	sem := make(chan struct{}, cfg.concurrency)
	var wg sync.WaitGroup
	var logMu sync.Mutex
	logf := func(format string, a ...any) {
		if cfg.verbose {
			logMu.Lock()
			fmt.Fprintf(stderr, format+"\n", a...)
			logMu.Unlock()
		}
	}
	opts := scan.Options{Timeout: cfg.timeout, Dial: deps.Dial, Version: Version, Quick: cfg.quick, Delay: cfg.delay}
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t scan.Target) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[i] = []*scan.Result{{Target: t, Err: "not scanned: interrupted or --max-time reached"}}
				return
			}
			addrs, err := resolve(ctx, t, cfg, deps)
			if err != nil {
				results[i] = []*scan.Result{{Target: t, Err: err.Error()}}
				logf("%s: %v", t, err)
				return
			}
			for _, a := range addrs {
				addr := net.JoinHostPort(a.String(), strconv.Itoa(t.Port))
				logf("%s: scanning %s", t, addr)
				r := scan.Scan(ctx, t, addr, opts)
				logf("%s: %s done in %s (%d connections)", t, addr, r.Elapsed.Truncate(time.Millisecond), r.ConnCount)
				results[i] = append(results[i], r)
			}
		}(i, t)
	}
	wg.Wait()
	return results
}

func resolve(ctx context.Context, t scan.Target, cfg config, deps *Deps) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(t.Host); err == nil {
		return []netip.Addr{a}, nil
	}
	lookup := deps.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	lctx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()
	addrs, err := lookup(lctx, t.Host)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, fmt.Errorf("cannot resolve %s: no such host", t.Host)
		}
		return nil, fmt.Errorf("cannot resolve %s: %v", t.Host, err)
	}
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		a = a.Unmap()
		if seen[a] || (cfg.family == "4" && !a.Is4()) || (cfg.family == "6" && !a.Is6()) {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no IPv%s address", t.Host, cfg.family)
	}
	if !cfg.allAddresses {
		out = out[:1]
	}
	return out, nil
}

func updateBaseline(base *baseline.File, reports []*audit.Report, acceptChanged, quick bool, now time.Time) (int, []string) {
	n := 0
	var skipped []string
	for _, r := range reports {
		keys := audit.BaselineKeys(r)
		if len(keys) == 0 {
			continue
		}
		changed := false
		for _, f := range r.Findings {
			changed = changed || (f.Check == "baseline" && f.Severity == finding.Critical)
		}
		if changed && !acceptChanged {
			skipped = append(skipped, r.Target)
			continue
		}
		// Keep key types not collected this run (quick mode, partial
		// failure) so the baseline does not lose information.
		if old := base.Hosts[r.Target]; old != nil {
			have := map[string]bool{}
			for _, k := range keys {
				have[k.Type] = true
			}
			for _, k := range old.Keys {
				if !have[k.Type] && (quick || !fullyScanned(r)) {
					keys = append(keys, k)
				}
			}
		}
		base.Set(r.Target, keys, now)
		n++
	}
	return n, skipped
}

func fullyScanned(r *audit.Report) bool {
	for _, a := range r.Addresses {
		if a.Error != "" {
			return false
		}
	}
	for _, k := range r.HostKeys {
		if k.Key() == nil {
			return false
		}
	}
	return true
}

func writeKnownHosts(path string, reports []*audit.Report, hash bool) error {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# written by ssh-hostkey-audit %s on %s\n", Version, time.Now().UTC().Format(time.RFC3339))
	sb.WriteString("# keys proved by a signature over the key exchange; authenticity still relies on this network path (TOFU)\n")
	for _, r := range reports {
		var names []string
		names = append(names, knownhosts.HostString(r.Host, r.Port))
		for _, a := range r.Addresses {
			if a.Error != "" {
				continue
			}
			if h, _, err := net.SplitHostPort(a.Address); err == nil {
				names = append(names, knownhosts.HostString(h, r.Port))
			}
		}
		names = uniq(names)
		seen := map[string]bool{}
		for _, k := range r.HostKeys {
			if k.Key() == nil || !k.Verified || k.Certificate != nil || seen[k.PublicKey] {
				continue
			}
			seen[k.PublicKey] = true
			if hash {
				for _, n := range names {
					salt := make([]byte, 20)
					if _, err := rand.Read(salt); err != nil {
						return err
					}
					fmt.Fprintf(&sb, "%s %s\n", knownhosts.HashedField(salt, n), k.PublicKey)
				}
			} else {
				fmt.Fprintf(&sb, "%s %s\n", strings.Join(names, ","), k.PublicKey)
			}
		}
	}
	return atomicWrite(path, []byte(sb.String()))
}

func atomicWrite(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".known_hosts-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func checkWritableDir(path string) error {
	dir := filepath.Dir(path)
	st, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("cannot write %s: %v", path, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("cannot write %s: %s is not a directory", path, dir)
	}
	f, err := os.CreateTemp(dir, ".write-test-*")
	if err != nil {
		return fmt.Errorf("cannot write %s: %v", path, err)
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

// parseInterleaved accepts flags before and after positional arguments.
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

func readTargets(path string) ([]string, error) {
	var r io.Reader
	if path == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		for _, f := range strings.Fields(line) {
			out = append(out, f)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return out, nil
}

func parseDays(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n < 0 || n > 3650 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q (use e.g. 30d or 72h)", s)
	}
	return d, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func uniq(l []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range l {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// sortedReports is used by the renderer for a stable summary.
func sortedReports(rs []*audit.Report) []*audit.Report {
	out := append([]*audit.Report(nil), rs...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Status > out[j].Status })
	return out
}
