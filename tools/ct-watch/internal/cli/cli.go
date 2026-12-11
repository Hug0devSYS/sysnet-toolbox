// Package cli implements ct-watch's command line interface.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/audit"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/caa"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/ct"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/deploy"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/policy"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/resolver"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/state"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/transport"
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

const usage = `ct-watch - watch Certificate Transparency for certificates issued for your domains

Usage:
  ct-watch [flags] <domain> [<domain>...]
  ct-watch [flags] --policy policy.json
  ct-watch [flags] --source none --input saved.json <domain>...

Sources (read-only HTTPS GETs): crt.sh JSON interface (default) and the
SSLMate Cert Spotter API v1 (token optional, from CERTSPOTTER_API_TOKEN or
--certspotter-token-file). Offline input: crt.sh or Cert Spotter JSON
answers, PEM certificates, or a file written by --save.

Checks on every unexpired certificate covering a watched name:
  unexpected-issuer  issuer not in --issuer / allowed_issuers      CRITICAL
  caa                issuer not authorised by the current CAA RRset
                     (RFC 8659 tree climbing, issuewild for wildcards) WARNING
  unexpected-name    name outside --name / expected_names            WARNING
  validity           longer than the CA/B Forum maximum at issuance  WARNING
  not-deployed       with --tlsaudit: valid certificate for audited
                     names served by no endpoint (renewed ones and
                     those younger than --deploy-grace excepted)       WARNING
  new-certificate    with --state: first seen since the last run     --new-severity
  foreign-names, revoked, no-caa (domain without CAA), caa-unknown-ca INFO

Flags:
`

const exitHelp = `
Name patterns: "www.example.com" (exact), "*.example.com" (exactly one
label, including the wildcard name itself), "**.example.com" (any depth).

Exit codes:
  0  OK        nothing above INFO
  1  WARNING   at least one warning
  2  CRITICAL  at least one critical finding (unexpected issuer)
  3  UNKNOWN   usage error, no CT source answered, CAA lookups failed,
               and nothing critical

Run it from cron or a systemd timer with --state to be told about each new
issuance once; the first run with a new state file is a silent baseline.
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
	policyFile  string
	issuers     listFlag
	names       listFlag
	ignore      listFlag
	noSub       bool
	sources     string
	inputs      listFlag
	tokenFile   string
	noCAA       bool
	resolvers   listFlag
	resolvConf  string
	tlsaudit    listFlag
	deployGrace string
	stateFile   string
	onlyNew     bool
	newSeverity string
	since       string
	save        string
	timeout     time.Duration
	retries     int
	maxTime     time.Duration
	json        bool
	verbose     bool
	version     bool
	certspotURL string
	crtshURL    string
}

// Deps lets tests replace the network.
type Deps struct {
	HTTPClient *http.Client
	Resolver   resolver.Resolver
	Now        func() time.Time
	Getenv     func(string) string
}

// Run executes the command and returns the exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, deps *Deps) int {
	if deps == nil {
		deps = &Deps{}
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Getenv == nil {
		deps.Getenv = os.Getenv
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "ct-watch: "+format+"\n", a...)
		return ExitUnknown
	}

	var cfg config
	fs := flag.NewFlagSet("ct-watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
		fmt.Fprint(stderr, exitHelp)
	}
	fs.StringVar(&cfg.policyFile, "policy", "", "JSON policy file (domains, allowed_issuers, expected_names, ignore_names, caa_identities, check_caa, include_subdomains)")
	fs.Var(&cfg.issuers, "issuer", "allowed issuer: substring of the issuer O/CN/DN, or caa:<domain> (repeatable, comma-separated)")
	fs.Var(&cfg.names, "name", "expected name pattern (repeatable, comma-separated)")
	fs.Var(&cfg.ignore, "ignore", "name pattern not to watch at all (repeatable, comma-separated)")
	fs.BoolVar(&cfg.noSub, "no-subdomains", false, "watch the given names only, not their subdomains")
	fs.StringVar(&cfg.sources, "source", "crtsh", "CT sources: crtsh, certspotter, both (crtsh,certspotter) or none")
	fs.Var(&cfg.inputs, "input", "read certificates from a file (crt.sh/Cert Spotter JSON, PEM, --save output; repeatable)")
	fs.StringVar(&cfg.tokenFile, "certspotter-token-file", "", "file holding a Cert Spotter API key (default: $CERTSPOTTER_API_TOKEN)")
	fs.BoolVar(&cfg.noCAA, "no-caa", false, "skip CAA checks (no DNS queries)")
	fs.Var(&cfg.resolvers, "resolver", "recursive resolver for CAA lookups, ip[:port] (repeatable; default: resolv.conf)")
	fs.StringVar(&cfg.resolvConf, "resolv-conf", "/etc/resolv.conf", "resolv.conf used when --resolver is not given")
	fs.Var(&cfg.tlsaudit, "tlsaudit", "tlsaudit --json output listing what production serves (repeatable)")
	fs.StringVar(&cfg.deployGrace, "deploy-grace", "72h", "age below which an undeployed certificate is only INFO (e.g. 72h, 3d)")
	fs.StringVar(&cfg.stateFile, "state", "", "state file remembering seen certificates (created on first run, mode 0600)")
	fs.BoolVar(&cfg.onlyNew, "only-new", false, "with --state: report only certificates not seen by previous runs")
	fs.StringVar(&cfg.newSeverity, "new-severity", "info", "severity of new-certificate findings: info, warning or critical")
	fs.StringVar(&cfg.since, "since", "", "only audit certificates issued within this period (e.g. 7d, 36h)")
	fs.StringVar(&cfg.save, "save", "", "save the collected certificates to this file (reusable with --input)")
	fs.DurationVar(&cfg.timeout, "timeout", 60*time.Second, "timeout of one HTTP request (crt.sh can be slow)")
	fs.IntVar(&cfg.retries, "retries", 2, "retries of a failed HTTP request (network errors, 429, 5xx)")
	fs.DurationVar(&cfg.maxTime, "max-time", 10*time.Minute, "overall time budget of the run")
	fs.BoolVar(&cfg.json, "json", false, "JSON output")
	fs.BoolVar(&cfg.verbose, "verbose", false, "log HTTP requests and DNS queries to stderr; list every certificate")
	fs.BoolVar(&cfg.version, "version", false, "print the version and exit")
	fs.StringVar(&cfg.crtshURL, "crtsh-url", "", "crt.sh base URL (for a mirror or a test server)")
	fs.StringVar(&cfg.certspotURL, "certspotter-url", "", "Cert Spotter issuances endpoint (for a test server)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUnknown
	}
	if cfg.version {
		fmt.Fprintln(stdout, "ct-watch", Version)
		return ExitOK
	}

	// Policy: file first, then flags and arguments add to it.
	pol := &policy.Policy{}
	if cfg.policyFile != "" {
		p, err := policy.Load(cfg.policyFile)
		if err != nil {
			return fail("policy: %v", err)
		}
		pol = p
	}
	pol.Domains = append(pol.Domains, fs.Args()...)
	pol.AllowedIssuers = append(pol.AllowedIssuers, cfg.issuers...)
	pol.ExpectedNames = append(pol.ExpectedNames, cfg.names...)
	pol.IgnoreNames = append(pol.IgnoreNames, cfg.ignore...)
	if cfg.noSub {
		f := false
		pol.IncludeSubdomains = &f
	}
	if cfg.noCAA {
		f := false
		pol.CheckCAA = &f
	}
	if err := pol.Validate(); err != nil {
		return fail("%v", err)
	}
	pol.Domains = uniq(pol.Domains)
	if len(pol.Domains) == 0 {
		return fail("no domain to watch (give domains as arguments or in --policy); see --help")
	}
	if len(pol.Domains) > 500 {
		return fail("too many domains (%d, limit 500)", len(pol.Domains))
	}

	newSev, err := parseSeverity(cfg.newSeverity)
	if err != nil {
		return fail("--new-severity: %v", err)
	}
	grace, err := parseDuration(cfg.deployGrace)
	if err != nil {
		return fail("--deploy-grace: %v", err)
	}
	var since time.Duration
	if cfg.since != "" {
		if since, err = parseDuration(cfg.since); err != nil || since <= 0 {
			return fail("--since: invalid period %q", cfg.since)
		}
	}
	if cfg.onlyNew && cfg.stateFile == "" {
		return fail("--only-new needs --state")
	}
	if cfg.timeout <= 0 || cfg.maxTime <= 0 || cfg.retries < 0 || cfg.retries > 10 {
		return fail("--timeout and --max-time must be positive, --retries between 0 and 10")
	}

	ctx, cancel := context.WithTimeout(ctx, cfg.maxTime)
	defer cancel()

	var logw io.Writer
	if cfg.verbose {
		logw = stderr
	}
	httpc := &ct.HTTP{Client: deps.HTTPClient, Timeout: cfg.timeout, Retries: cfg.retries, UserAgent: "ct-watch/" + Version + " (+https://github.com/Hug0devSYS/sysnet-toolbox)", Log: logw}
	now := deps.Now()
	nowFn := func() time.Time { return now }

	var sources []ct.Source
	srcNames := strings.Split(strings.ToLower(cfg.sources), ",")
	if cfg.sources == "both" {
		srcNames = []string{"crtsh", "certspotter"}
	}
	for _, s := range srcNames {
		switch strings.TrimSpace(s) {
		case "crtsh", "crt.sh":
			sources = append(sources, &ct.CrtSh{HTTP: httpc, BaseURL: cfg.crtshURL, Now: nowFn})
		case "certspotter":
			tok := strings.TrimSpace(deps.Getenv("CERTSPOTTER_API_TOKEN"))
			if cfg.tokenFile != "" {
				b, err := os.ReadFile(cfg.tokenFile)
				if err != nil {
					return fail("--certspotter-token-file: %v", err)
				}
				tok = strings.TrimSpace(string(b))
			}
			sources = append(sources, &ct.CertSpotter{HTTP: httpc, BaseURL: cfg.certspotURL, Token: tok, Now: nowFn})
		case "none", "":
		default:
			return fail("--source: unknown source %q (crtsh, certspotter, both, none)", s)
		}
	}
	if len(sources) == 0 && len(cfg.inputs) == 0 {
		return fail("--source none needs at least one --input")
	}

	acfg := audit.Config{
		Policy: pol, Sources: sources, Inputs: cfg.inputs, DeployGrace: grace,
		OnlyNew: cfg.onlyNew, NewSeverity: newSev, Since: since, Now: now,
	}
	if pol.CAAEnabled() {
		r := deps.Resolver
		if r == nil {
			var servers []netip.AddrPort
			for _, s := range cfg.resolvers {
				ap, err := resolver.ParseServer(s)
				if err != nil {
					return fail("--resolver: %v", err)
				}
				servers = append(servers, ap)
			}
			if len(servers) == 0 {
				if servers, err = resolver.SystemServers(cfg.resolvConf); err != nil {
					return fail("reading %s: %v (use --resolver or --no-caa)", cfg.resolvConf, err)
				}
			}
			r = &resolver.Stub{Servers: servers, X: &transport.Net{Timeout: 3 * time.Second, Retries: 1}, Log: logw}
		}
		acfg.CAA = &caa.Checker{R: r}
	}
	if len(cfg.tlsaudit) > 0 {
		inv, err := deploy.Load(cfg.tlsaudit...)
		if err != nil {
			return fail("--tlsaudit: %v", err)
		}
		acfg.Inventory = inv
	}
	var st *state.State
	if cfg.stateFile != "" {
		if st, err = state.Load(cfg.stateFile); err != nil {
			return fail("--state: %v", err)
		}
		acfg.State = st
	}

	rep := audit.Run(ctx, acfg)
	rep.Version = Version

	sourcesOK := true
	for _, f := range rep.Findings {
		if f.Check == "source" && f.Severity == finding.Unknown || f.Check == "interrupted" {
			sourcesOK = false
		}
	}
	var extra []string
	if cfg.save != "" {
		if err := ct.Save(cfg.save, pol.Domains, rep.Collected, now); err != nil {
			extra = append(extra, fmt.Sprintf("--save: %v", err))
		}
	}
	if st != nil {
		if sourcesOK {
			st.Record(rep.Collected, pol.Domains, now, 30*24*time.Hour)
			if err := st.Save(cfg.stateFile); err != nil {
				extra = append(extra, fmt.Sprintf("--state: %v", err))
			}
		} else {
			extra = append(extra, "state file not updated: CT data incomplete")
		}
	}
	for _, e := range extra {
		sev := finding.Unknown
		if strings.HasPrefix(e, "state file not updated") {
			sev = finding.Info
		}
		rep.Findings = append(rep.Findings, finding.Finding{Check: "output", Severity: sev, Message: e})
		if sev == finding.Unknown {
			rep.Summary.Unknown++
			if rep.Status < finding.Unknown {
				rep.Status = finding.Unknown
			}
		} else {
			rep.Summary.Info++
		}
	}

	if cfg.json {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return fail("%v", err)
		}
	} else {
		writeText(stdout, rep, cfg.verbose)
	}
	return finding.ExitCode(rep.Status)
}

func parseSeverity(s string) (finding.Severity, error) {
	switch strings.ToLower(s) {
	case "info":
		return finding.Info, nil
	case "warning":
		return finding.Warning, nil
	case "critical":
		return finding.Critical, nil
	}
	return 0, fmt.Errorf("unknown severity %q (info, warning, critical)", s)
}

// parseDuration accepts Go durations plus a "d" (day) suffix.
func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseFloat(d, 64)
		if err != nil || n < 0 || n > 36500 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n * 24 * float64(time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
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
