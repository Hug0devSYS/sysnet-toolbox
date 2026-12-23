// Package lint runs zonelint's checks over parsed zone files.
package lint

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/zone"
)

// Severity of a finding. Unknown (a check could not run) ranks above
// Warning but below Critical, so a definite error is never hidden.
type Severity int

// Severities, from least to most severe.
const (
	OK Severity = iota
	Info
	Warning
	Unknown
	Critical
)

var sevNames = []string{"OK", "INFO", "WARNING", "UNKNOWN", "CRITICAL"}

func (s Severity) String() string {
	if s >= 0 && int(s) < len(sevNames) {
		return sevNames[s]
	}
	return fmt.Sprintf("Severity(%d)", int(s))
}

// MarshalJSON encodes the severity as its lowercase name.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(strings.ToLower(s.String())) }

// ParseSeverity parses info, warning or critical.
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(s) {
	case "info":
		return Info, true
	case "warning", "warn":
		return Warning, true
	case "critical", "crit", "error":
		return Critical, true
	}
	return OK, false
}

// Finding is one problem found in a zone.
type Finding struct {
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	File     string   `json:"file,omitempty"`
	Line     int      `json:"line,omitempty"`
	Name     string   `json:"name,omitempty"`
	Message  string   `json:"message"`
}

// Report is the result for one zone file.
type Report struct {
	File     string    `json:"file"`
	Origin   string    `json:"origin"`
	Serial   *uint32   `json:"serial,omitempty"`
	Records  int       `json:"records"`
	Signed   bool      `json:"signed"`
	Status   Severity  `json:"status"`
	Findings []Finding `json:"findings"`
}

// Status returns the overall status of a set of findings (Info counts as
// OK).
func Status(fs []Finding) Severity {
	st := OK
	for _, f := range fs {
		if f.Severity > st {
			st = f.Severity
		}
	}
	if st == Info {
		return OK
	}
	return st
}

// ExitCode maps a status to a Nagios-compatible exit code.
func ExitCode(s Severity) int {
	switch s {
	case Warning:
		return 1
	case Critical:
		return 2
	case Unknown:
		return 3
	}
	return 0
}

// Check describes one check ID.
type Check struct {
	ID          string
	Description string
}

// Checks lists every check ID with a short description (--list-checks).
var Checks = []Check{
	{"syntax", "zone file syntax errors (the zone would not load)"},
	{"out-of-zone", "records whose owner is outside the zone origin (ignored by servers)"},
	{"soa", "SOA missing, duplicated or not at the apex"},
	{"soa-timers", "SOA refresh/retry/expire/minimum outside RFC 1912 / RIPE-203 ranges"},
	{"soa-rname", "SOA RNAME written as an e-mail address"},
	{"soa-serial", "date-based serial (YYYYMMDDnn) that is not a valid or past date"},
	{"ns", "apex NS RRset missing or with a single name server"},
	{"cname", "CNAME at the apex, next to other data, several CNAMEs, CNAME loops"},
	{"occluded", "data below a delegation or a DNAME that will never be served"},
	{"glue-missing", "in-bailiwick name server without glue below a delegation"},
	{"glue-unused", "address records below a delegation not used by any NS (stale glue)"},
	{"ns-target", "in-zone name server name that does not exist or has no address"},
	{"target-missing", "CNAME/MX/SRV/SVCB/HTTPS/PTR target inside the zone that does not exist"},
	{"target-no-address", "MX/SRV/SVCB/HTTPS target inside the zone without A/AAAA"},
	{"target-cname", "MX/NS/SRV target that is a CNAME (RFC 2181 10.3, RFC 2782)"},
	{"target-ip", "target written as an IP address (e.g. MX 10 192.0.2.1)"},
	{"missing-dot", "name that probably lacks a trailing dot (origin appended twice)"},
	{"null-mx", "null MX (RFC 7505) with a preference other than 0 or next to other MX"},
	{"hostname", "host names (A/AAAA owners, MX/NS targets, SOA MNAME) that break the LDH rule"},
	{"ttl-mismatch", "records of one RRset with different TTLs (RFC 2181 5.2)"},
	{"ttl-range", "TTL above --ttl-max or equal to 0"},
	{"no-default-ttl", "records relying on an implicit TTL because there is no $TTL"},
	{"duplicate", "identical records (servers keep only one)"},
	{"class", "records of a class other than IN, or mixed classes"},
	{"txt-policy", "several SPF (v=spf1) or DMARC records at one name, deprecated SPF RR type"},
	{"caa", "CAA tags that are invalid or unknown with the critical flag (blocks issuance)"},
	{"srv-name", "SRV owner not of the form _service._proto.name"},
	{"rrsig-time", "RRSIG expired, expiring within --sig-warn or not yet valid"},
	{"rrsig-missing", "signed zone with authoritative RRsets that have no RRSIG"},
	{"dnssec-placement", "DS at the apex or at a non-delegation, DNSKEY outside the apex"},
	{"insecure-delegation", "delegation without DS in a signed zone"},
	{"delegation-mismatch", "NS set of a delegation differs from the child zone's apex NS"},
	{"glue-mismatch", "glue addresses differ from the child zone's address records"},
	{"ds-mismatch", "DS in the parent that matches no DNSKEY of the child, or unsigned child"},
	{"ptr-missing", "A/AAAA whose address is in a loaded reverse zone without PTR"},
	{"ptr-mismatch", "PTR to a forward name that does not have that address"},
	{"serial", "content changed but serial not incremented compared with the previous revision"},
}

// KnownCheck reports whether id is a check ID.
func KnownCheck(id string) bool {
	for _, c := range Checks {
		if c.ID == id {
			return true
		}
	}
	return false
}

type collector struct {
	rep      *Report
	disabled map[string]bool
	fileDis  map[string]bool
}

func (c *collector) add(check string, sev Severity, rr *zone.RR, name, format string, a ...any) {
	if c.disabled[check] || c.fileDis[check] || c.fileDis["all"] {
		return
	}
	f := Finding{Check: check, Severity: sev, Name: name, Message: fmt.Sprintf(format, a...)}
	if rr != nil {
		if rr.Ignore[check] || rr.Ignore["all"] {
			return
		}
		f.File, f.Line = rr.File, rr.Line
		if f.Name == "" {
			f.Name = rr.Owner.String()
		}
	}
	c.rep.Findings = append(c.rep.Findings, f)
}
