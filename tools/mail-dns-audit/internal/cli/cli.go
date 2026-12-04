// Package cli implements mail-dns-audit's command line interface.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/audit"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dane"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/mtasts"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/resolver"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/transport"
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

const usage = `mail-dns-audit - audit the mail-related DNS of a domain in one pass

Usage:
  mail-dns-audit [flags] <domain> [<domain>...]
  mail-dns-audit [flags] --file domains.txt

Checks (read-only; DNS queries, one HTTPS GET for MTA-STS, and with --smtp
an EHLO/STARTTLS/QUIT dialog per MX host, never MAIL FROM):
  mx       MX RRset, null MX (RFC 7505), CNAME/IP-literal targets, addresses
  spf      syntax, 10 DNS-lookup and 2 void-lookup limits (RFC 7208 4.6.4),
           include loops, +all/?all, ptr, broad networks
  dmarc    policy discovery (DMARCbis tree walk), p/sp/pct/t, rua/ruf and
           external report authorisation (RFC 7489 7.1)
  dkim     key records of the given selectors (+ common selector names):
           syntax, revoked keys, RSA < 2048 bits, testing flag
  mta-sts  _mta-sts TXT, HTTPS policy fetch (no redirects), MX coverage
  tls-rpt  _smtp._tls record syntax; required when MTA-STS/DANE are used
  dane     TLSA at _25._tcp.<mx>: DNSSEC status (AD bit), usability for SMTP
           (RFC 7672); with --smtp, match against the live certificate

Flags:
`

const exitHelp = `
Exit codes:
  0  OK        no warning
  1  WARNING   at least one warning
  2  CRITICAL  at least one critical finding (SPF permerror, MX not covered
               by an enforced MTA-STS policy, TLSA mismatch, ...)
  3  UNKNOWN   usage error, or a check could not complete and nothing is
               critical

DNSSEC status comes from the AD bit set by the recursive resolver: use a
validating resolver you trust (local unbound, systemd-resolved with
DNSSEC=yes, ...) and a trusted path to it.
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
	json        bool
	file        string
	resolvers   listFlag
	resolvConf  string
	timeout     time.Duration
	maxTime     time.Duration
	selectors   listFlag
	noProbe     bool
	orgDomain   string
	skip        listFlag
	smtp        bool
	smtpPort    uint
	smtpTimeout time.Duration
	helo        string
	certWarn    string
	verbose     bool
	version     bool
}

// Deps lets tests replace the network.
type Deps struct {
	Exchanger transport.Exchanger
	Fetcher   mtasts.Fetcher
	// Prober customises the SMTP prober (port, dialer, roots); flags
	// still apply on top of it.
	Prober *dane.Prober
}

// Run executes the CLI and returns the exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, deps *Deps) int {
	var cfg config
	fs := flag.NewFlagSet("mail-dns-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&cfg.json, "json", false, "emit a JSON array of reports on stdout")
	fs.StringVar(&cfg.file, "file", "", "read domains from a file (one per line, # comments; - for stdin)")
	fs.Var(&cfg.resolvers, "resolver", "recursive resolver address[:port] (repeatable or comma-separated; default: resolv.conf)")
	fs.StringVar(&cfg.resolvConf, "resolv-conf", "/etc/resolv.conf", "resolv.conf used when --resolver is not given")
	fs.DurationVar(&cfg.timeout, "timeout", 3*time.Second, "per-query and HTTPS timeout")
	fs.DurationVar(&cfg.maxTime, "max-time", 60*time.Second, "overall time budget per domain")
	fs.Var(&cfg.selectors, "dkim-selector", "DKIM selector to check (repeatable or comma-separated)")
	fs.BoolVar(&cfg.noProbe, "no-dkim-probe", false, "do not try common DKIM selector names")
	fs.StringVar(&cfg.orgDomain, "org-domain", "", "organisational domain for DMARC discovery (replaces the tree walk)")
	fs.Var(&cfg.skip, "skip", "checks to skip: "+strings.Join(audit.Checks, ","))
	fs.BoolVar(&cfg.smtp, "smtp", false, "probe every MX host with EHLO/STARTTLS (DANE match, MTA-STS certificate, expiry)")
	fs.UintVar(&cfg.smtpPort, "smtp-port", 25, "SMTP port for --smtp")
	fs.DurationVar(&cfg.smtpTimeout, "smtp-timeout", 10*time.Second, "timeout per SMTP probe")
	fs.StringVar(&cfg.helo, "helo", "", "EHLO name for --smtp (default: this host's name)")
	fs.StringVar(&cfg.certWarn, "cert-warn", "14d", "warn when an MX certificate expires within this duration (e.g. 21d, 72h)")
	fs.BoolVar(&cfg.verbose, "v", false, "log every DNS query to stderr")
	fs.BoolVar(&cfg.version, "version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
		fmt.Fprint(stderr, exitHelp)
	}
	domains, err := parseInterleaved(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUnknown
	}
	if cfg.version {
		fmt.Fprintf(stdout, "mail-dns-audit %s\n", Version)
		return ExitOK
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "mail-dns-audit: "+format+"\n", a...)
		return ExitUnknown
	}
	if cfg.file != "" {
		more, err := readDomains(cfg.file)
		if err != nil {
			return fail("%v", err)
		}
		domains = append(domains, more...)
	}
	if len(domains) == 0 {
		return fail("missing <domain> argument (see --help)")
	}
	seen := map[string]bool{}
	var uniq []string
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if err := validDomain(d); err != nil {
			return fail("invalid domain %q: %v", d, err)
		}
		if !seen[d] {
			seen[d] = true
			uniq = append(uniq, d)
		}
	}
	if cfg.timeout <= 0 || cfg.maxTime <= 0 || cfg.smtpTimeout <= 0 {
		return fail("--timeout, --max-time and --smtp-timeout must be positive")
	}
	if cfg.smtpPort == 0 || cfg.smtpPort > 65535 {
		return fail("--smtp-port must be between 1 and 65535")
	}
	certWarn, err := parseDays(cfg.certWarn)
	if err != nil {
		return fail("--cert-warn: %v", err)
	}
	skip := map[string]bool{}
	for _, s := range cfg.skip {
		ok := false
		for _, c := range audit.Checks {
			ok = ok || c == s
		}
		if !ok {
			return fail("--skip: unknown check %q (known: %s)", s, strings.Join(audit.Checks, ", "))
		}
		skip[s] = true
	}
	for _, s := range cfg.selectors {
		if err := dnswire.ValidateName(s + ".x."); err != nil || strings.Contains(s, "..") || strings.HasPrefix(s, ".") {
			return fail("invalid DKIM selector %q", s)
		}
	}
	var servers []netip.AddrPort
	for _, r := range cfg.resolvers {
		ap, err := resolver.ParseServer(r)
		if err != nil {
			return fail("%v", err)
		}
		servers = append(servers, ap)
	}
	if len(servers) == 0 {
		if servers, err = resolver.SystemServers(cfg.resolvConf); err != nil {
			return fail("cannot read resolvers: %v (use --resolver)", err)
		}
	}
	if deps == nil {
		deps = &Deps{}
	}
	x := deps.Exchanger
	if x == nil {
		x = &transport.Net{Timeout: cfg.timeout, Retries: 1}
	}
	fetcher := deps.Fetcher
	if fetcher == nil {
		fetcher = mtasts.NewHTTPFetcher(cfg.timeout+2*time.Second, http.DefaultTransport.(*http.Transport).Clone())
	}
	var prober *dane.Prober
	if cfg.smtp {
		p := dane.Prober{}
		if deps.Prober != nil {
			p = *deps.Prober
		}
		if p.Port == 0 {
			p.Port = int(cfg.smtpPort)
		}
		p.Timeout = cfg.smtpTimeout
		p.Helo = cfg.helo
		if p.Helo == "" {
			p.Helo = defaultHelo()
		}
		prober = &p
	}

	var reports []*audit.Report
	worst := finding.OK
	for _, d := range uniq {
		if ctx.Err() != nil {
			break
		}
		stub := &resolver.Stub{Servers: servers, X: x}
		if cfg.verbose {
			stub.Log = stderr
		}
		dctx, cancel := context.WithTimeout(ctx, cfg.maxTime)
		rep := audit.Run(dctx, audit.Config{
			Resolver: stub, Fetcher: fetcher, Prober: prober,
			Selectors: cfg.selectors, ProbeSelectors: !cfg.noProbe,
			OrgDomain: cfg.orgDomain, Skip: skip, CertWarn: certWarn,
		}, d)
		cancel()
		reports = append(reports, rep)
		if rep.Status > worst {
			worst = rep.Status
		}
		if !cfg.json {
			renderText(stdout, rep)
		}
	}
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "mail-dns-audit: interrupted")
		worst = maxSev(worst, finding.Unknown)
	}
	if cfg.json {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if reports == nil {
			reports = []*audit.Report{}
		}
		if err := enc.Encode(reports); err != nil {
			return fail("%v", err)
		}
	}
	return finding.ExitCode(worst)
}

func maxSev(a, b finding.Severity) finding.Severity {
	if b > a {
		return b
	}
	return a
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

func readDomains(path string) ([]string, error) {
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
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

func validDomain(d string) error {
	if d == "" || !strings.Contains(d, ".") {
		return errors.New("need a fully qualified domain name")
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 {
			return errors.New("empty or too long label")
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return fmt.Errorf("invalid character %q (use the A-label form for IDNs)", c)
			}
		}
	}
	if len(d) > 253 {
		return errors.New("name too long")
	}
	return nil
}

// parseDays parses a Go duration or a number of days ("14d").
func parseDays(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		var days float64
		if _, err := fmt.Sscanf(n, "%g", &days); err != nil || days < 0 || days > 3650 || days != days {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days * 24 * float64(time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

func defaultHelo() string {
	h, err := os.Hostname()
	if err != nil || !strings.Contains(h, ".") {
		return "mail-dns-audit.invalid"
	}
	return h
}
