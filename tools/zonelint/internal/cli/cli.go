// Package cli implements zonelint's command line interface.
package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/dnsname"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/lint"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/prev"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/zone"
)

// Version is overridden at build time with -ldflags "-X .../cli.Version=x.y.z".
var Version = "0.1.0"

const usage = `zonelint - offline lint of DNS zone files (RFC 1035 master files)

Usage:
  zonelint [flags] <zonefile>[=<origin>] [<zonefile>[=<origin>]...]

The origin of each file comes from "file=origin", --origin (one file), a
$ORIGIN directive before the first record, or the file name (db.example.com,
example.com.zone, example.com.db). Give the forward and reverse zones (and
parent and child zones) together to enable the cross-zone checks: PTR
consistency, delegation NS/glue/DS against the child.

Nothing is sent on the network; with --git-rev, git is run locally to read
the previous revision of each file.

Flags:
`

const exitHelp = `
Exit codes:
  0  OK        no warning (informational notes only)
  1  WARNING   at least one warning
  2  CRITICAL  at least one critical finding (syntax error, CNAME conflict,
               missing glue, serial not incremented, expired RRSIG, ...)
  3  UNKNOWN   usage error, unreadable file or git failure, and nothing
               is critical

Suppress a finding on one record with a comment on its line:
  www  CNAME  lb.example.net.  ; zonelint:ignore=missing-dot
or for a whole file:  ; zonelint:disable=ttl-range,glue-unused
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
	json       bool
	format     string
	origin     string
	quiet      bool
	minSev     string
	disable    listFlag
	listChecks bool
	gitRev     string
	previous   string
	noInclude  bool
	sigWarn    string
	ttlMax     string
	now        string
	maxRecords int
	version    bool
}

// Deps lets tests replace git and the clock.
type Deps struct {
	Git prev.Runner
	Now func() time.Time
}

// Exit codes.
const (
	ExitOK       = 0
	ExitWarning  = 1
	ExitCritical = 2
	ExitUnknown  = 3
)

// Run executes the CLI and returns the exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, deps *Deps) int {
	if deps == nil {
		deps = &Deps{}
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	var cfg config
	fs := flag.NewFlagSet("zonelint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&cfg.json, "json", false, "JSON output (same as --format json)")
	fs.StringVar(&cfg.format, "format", "text", "output format: text, json or github (workflow annotations)")
	fs.StringVar(&cfg.origin, "origin", "", "zone origin (only with a single file)")
	fs.BoolVar(&cfg.quiet, "q", false, "hide informational findings (same as --min-severity warning)")
	fs.StringVar(&cfg.minSev, "min-severity", "info", "lowest severity shown: info, warning or critical (exit code unchanged)")
	fs.Var(&cfg.disable, "disable", "check IDs to disable (repeatable or comma-separated; see --list-checks)")
	fs.BoolVar(&cfg.listChecks, "list-checks", false, "list check IDs and exit")
	fs.StringVar(&cfg.gitRev, "git-rev", "", "compare each file with this git revision (e.g. HEAD, origin/main) for the serial check")
	fs.StringVar(&cfg.previous, "previous", "", "previous version of the zone file for the serial check (single file)")
	fs.BoolVar(&cfg.noInclude, "no-include", false, "refuse $INCLUDE directives")
	fs.StringVar(&cfg.sigWarn, "sig-warn", "7d", "warn when an RRSIG expires within this duration (0 disables; e.g. 72h, 10d)")
	fs.StringVar(&cfg.ttlMax, "ttl-max", "7d", "warn about TTLs above this value")
	fs.StringVar(&cfg.now, "now", "", "reference time for RRSIG checks (RFC 3339; default: now)")
	fs.IntVar(&cfg.maxRecords, "max-records", zone.DefaultMaxRecords, "stop parsing a zone after this many records")
	fs.BoolVar(&cfg.version, "version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
		fmt.Fprint(stderr, exitHelp)
	}
	files, err := parseInterleaved(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUnknown
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "zonelint: "+format+"\n", a...)
		return ExitUnknown
	}
	if cfg.version {
		fmt.Fprintf(stdout, "zonelint %s\n", Version)
		return ExitOK
	}
	if cfg.listChecks {
		for _, c := range lint.Checks {
			fmt.Fprintf(stdout, "%-20s %s\n", c.ID, c.Description)
		}
		return ExitOK
	}
	if cfg.json {
		cfg.format = "json"
	}
	switch cfg.format {
	case "text", "json", "github":
	default:
		return fail("--format must be text, json or github")
	}
	minSev, ok := lint.ParseSeverity(cfg.minSev)
	if !ok {
		return fail("--min-severity must be info, warning or critical")
	}
	if cfg.quiet && minSev < lint.Warning {
		minSev = lint.Warning
	}
	if len(files) == 0 {
		return fail("missing zone file argument (see --help)")
	}
	if cfg.origin != "" && len(files) > 1 {
		return fail("--origin needs a single file; use file=origin for several files")
	}
	if cfg.previous != "" && len(files) > 1 {
		return fail("--previous needs a single file; use --git-rev for several files")
	}
	if cfg.previous != "" && cfg.gitRev != "" {
		return fail("--previous and --git-rev are mutually exclusive")
	}
	if cfg.maxRecords <= 0 {
		return fail("--max-records must be positive")
	}
	disabled := map[string]bool{}
	for _, id := range cfg.disable {
		if !lint.KnownCheck(id) {
			return fail("--disable: unknown check %q (see --list-checks)", id)
		}
		disabled[id] = true
	}
	sigWarn, err := parseDuration(cfg.sigWarn)
	if err != nil {
		return fail("--sig-warn: %v", err)
	}
	ttlMax, err := parseDuration(cfg.ttlMax)
	if err != nil || ttlMax <= 0 || ttlMax/time.Second > zone.MaxTTL {
		return fail("--ttl-max: invalid value %q", cfg.ttlMax)
	}
	now := deps.Now()
	if cfg.now != "" {
		if now, err = time.Parse(time.RFC3339, cfg.now); err != nil {
			return fail("--now: %v", err)
		}
	}

	type spec struct {
		path, origin, from string
	}
	var specs []spec
	seen := map[string]bool{}
	for _, a := range files {
		path, org := a, ""
		if i := strings.LastIndexByte(a, '='); i > 0 {
			path, org = a[:i], a[i+1:]
			if org == "" {
				return fail("%s: empty origin after '='", a)
			}
		}
		if seen[path] {
			continue
		}
		seen[path] = true
		from := "argument"
		if org == "" && cfg.origin != "" {
			org = cfg.origin
		}
		if org == "" {
			org, from = originFromFile(path)
		}
		if org == "" {
			return fail("%s: cannot determine the zone origin; give it as %s=example.com or with --origin", path, path)
		}
		specs = append(specs, spec{path, org, from})
	}

	var inputs []*lint.Input
	unknown := false
	for _, s := range specs {
		if err := ctx.Err(); err != nil {
			return fail("interrupted")
		}
		o, _, err := dnsname.Parse(strings.TrimSuffix(s.origin, ".")+".", dnsname.Root)
		if s.origin == "." {
			o, err = dnsname.Root, nil
		}
		if err != nil {
			return fail("%s: invalid origin %q: %v", s.path, s.origin, err)
		}
		popts := zone.Options{Origin: o, NoInclude: cfg.noInclude, MaxRecords: cfg.maxRecords}
		res := zone.ParseFile(s.path, popts)
		if res.FatalErr != nil && len(res.Records) == 0 && len(res.Files) == 0 {
			fmt.Fprintf(stderr, "zonelint: %s: %v\n", s.path, res.FatalErr)
			unknown = true
			continue
		}
		in := &lint.Input{Path: s.path, Origin: o, Res: res}
		switch {
		case cfg.previous != "":
			in.Prev = zone.ParseFile(cfg.previous, popts)
			if in.Prev.FatalErr != nil && len(in.Prev.Files) == 0 {
				in.Prev, in.PrevErr = nil, in.Prev.FatalErr
			}
		case cfg.gitRev != "":
			gfs, err := prev.NewFS(ctx, s.path, cfg.gitRev, deps.Git, 0)
			if err != nil {
				in.PrevErr = err
				break
			}
			popts.FS = gfs
			p := zone.ParseFile(s.path, popts)
			if p.FatalErr != nil && len(p.Files) == 0 {
				if errors.Is(p.FatalErr, os.ErrNotExist) {
					in.PrevNote = fmt.Sprintf("file not present in %s: serial not compared", cfg.gitRev)
				} else {
					in.PrevErr = p.FatalErr
				}
				break
			}
			in.Prev = p
		}
		inputs = append(inputs, in)
	}
	reports := lint.Lint(inputs, lint.Config{Now: now, SigWarn: sigWarn, TTLMax: uint32(ttlMax / time.Second), Disabled: disabled})
	from := map[string]string{}
	for _, s := range specs {
		from[s.path] = s.from
	}
	status := lint.OK
	for _, r := range reports {
		if r.Status > status {
			status = r.Status
		}
	}
	if unknown && status < lint.Unknown {
		status = lint.Unknown
	}
	switch cfg.format {
	case "json":
		out := make([]jsonReport, 0, len(reports))
		for _, r := range reports {
			out = append(out, jsonReport{Report: filter(r, minSev), OriginFrom: from[r.File]})
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return fail("%v", err)
		}
	case "github":
		renderGitHub(stdout, reports, minSev)
	default:
		renderText(stdout, reports, minSev, from)
	}
	return lint.ExitCode(status)
}

type jsonReport struct {
	*lint.Report
	OriginFrom string `json:"origin_from"`
}

func filter(r *lint.Report, min lint.Severity) *lint.Report {
	c := *r
	c.Findings = []lint.Finding{}
	for _, f := range r.Findings {
		if f.Severity >= min {
			c.Findings = append(c.Findings, f)
		}
	}
	return &c
}

// originFromFile looks for a $ORIGIN before the first record, then derives
// the origin from the file name.
func originFromFile(path string) (string, string) {
	if f, err := os.Open(path); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for n := 0; sc.Scan() && n < 1000; n++ {
			line := strings.TrimSpace(sc.Text())
			if i := strings.IndexByte(line, ';'); i >= 0 {
				line = strings.TrimSpace(line[:i])
			}
			if line == "" {
				continue
			}
			fields := strings.Fields(line)
			switch strings.ToUpper(fields[0]) {
			case "$TTL":
				continue
			case "$ORIGIN":
				if len(fields) == 2 && strings.HasSuffix(fields[1], ".") {
					return fields[1], "$ORIGIN"
				}
			}
			break
		}
	}
	base := filepath.Base(path)
	for _, suf := range []string{".signed", ".zone", ".db", ".dns", ".txt"} {
		base = strings.TrimSuffix(base, suf)
	}
	for _, suf := range []string{".signed", ".zone"} {
		base = strings.TrimSuffix(base, suf)
	}
	base = strings.TrimPrefix(base, "db.")
	if !strings.Contains(base, ".") {
		return "", ""
	}
	if _, _, err := dnsname.Parse(base+".", dnsname.Root); err != nil {
		return "", ""
	}
	if ok, _ := dnsname.MustParse(base + ".").IsHostname(false); !ok {
		return "", ""
	}
	return base + ".", "file name"
}

// parseDuration accepts Go durations plus a "d" (day) suffix.
func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "0" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil || n < 0 || n > 36500 || n != n {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

// parseInterleaved parses flags that may appear after positional arguments.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if rest[0] == "--" {
			return append(pos, rest[1:]...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func renderText(w io.Writer, reports []*lint.Report, min lint.Severity, from map[string]string) {
	counts := map[lint.Severity]int{}
	for _, r := range reports {
		counts[r.Status]++
		serial := "no SOA"
		if r.Serial != nil {
			serial = "serial " + strconv.FormatUint(uint64(*r.Serial), 10)
		}
		extra := ""
		if r.Signed {
			extra = ", signed"
		}
		if from[r.File] == "file name" {
			extra += ", origin from file name"
		}
		fmt.Fprintf(w, "%s  %s (%s, %d records%s): %s\n", r.File, r.Origin, serial, r.Records, extra, r.Status)
		for _, f := range r.Findings {
			if f.Severity < min {
				continue
			}
			loc := f.File
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			if loc == "" {
				loc = r.File
			}
			fmt.Fprintf(w, "  %-8s %s [%s] %s\n", f.Severity, loc, f.Check, f.Message)
		}
	}
	if len(reports) > 1 {
		var parts []string
		for _, s := range []lint.Severity{lint.Critical, lint.Unknown, lint.Warning, lint.OK} {
			if counts[s] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[s], strings.ToLower(s.String())))
			}
		}
		fmt.Fprintf(w, "%d zones: %s\n", len(reports), strings.Join(parts, ", "))
	}
}

// renderGitHub writes GitHub Actions workflow commands (annotations).
func renderGitHub(w io.Writer, reports []*lint.Report, min lint.Severity) {
	var lines []string
	for _, r := range reports {
		for _, f := range r.Findings {
			if f.Severity < min {
				continue
			}
			level := "notice"
			switch f.Severity {
			case lint.Critical, lint.Unknown:
				level = "error"
			case lint.Warning:
				level = "warning"
			}
			file := f.File
			if file == "" {
				file = r.File
			}
			var b bytes.Buffer
			fmt.Fprintf(&b, "::%s file=%s", level, ghProp(file))
			if f.Line > 0 {
				fmt.Fprintf(&b, ",line=%d", f.Line)
			}
			fmt.Fprintf(&b, ",title=%s::%s", ghProp("zonelint "+f.Check), ghData(f.Message))
			lines = append(lines, b.String())
		}
	}
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}
}

func ghData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

func ghProp(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(s)
}
