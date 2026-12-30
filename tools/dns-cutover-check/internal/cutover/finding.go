package cutover

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Severity of a finding.
type Severity int

// Severities, in increasing order.
const (
	Info Severity = iota
	Warning
	Critical
)

func (s Severity) String() string {
	switch s {
	case Info:
		return "info"
	case Warning:
		return "warning"
	default:
		return "critical"
	}
}

// MarshalJSON encodes the severity as its name.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// ParseSeverity parses info, warning or critical.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(s) {
	case "info":
		return Info, nil
	case "warning", "warn":
		return Warning, nil
	case "critical", "crit":
		return Critical, nil
	}
	return 0, fmt.Errorf("unknown severity %q (info, warning, critical)", s)
}

// Finding is one reported problem or note.
type Finding struct {
	Severity Severity `json:"severity"`
	Check    string   `json:"check"`
	Name     string   `json:"name,omitempty"`
	Type     string   `json:"type,omitempty"`
	Server   string   `json:"server,omitempty"`
	Message  string   `json:"message"`
	Old      []string `json:"old,omitempty"`
	New      []string `json:"new,omitempty"`
}

// Check describes a check ID.
type Check struct {
	ID          string
	Severity    Severity // usual severity
	Description string
}

// Checks lists every check ID, for --list-checks and the README.
var Checks = []Check{
	{"new-unusable", Critical, "a new server times out, refuses the zone, answers SERVFAIL or without the AA bit"},
	{"old-unusable", Warning, "an old server does not answer for the zone (its answers are not used as reference)"},
	{"missing", Critical, "an RRset served by the old servers is absent (NXDOMAIN/NODATA) on a new server"},
	{"rrset-differs", Critical, "the new server serves different records for a name and type"},
	{"cname-flattened", Warning, "the old servers answer with a CNAME, the new server with flattened addresses (ALIAS/ANAME)"},
	{"cname-introduced", Warning, "the new server answers with a CNAME where the old servers serve records"},
	{"txt-split-differs", Warning, "TXT character-strings are split differently (same joined text: fine for SPF/DKIM, not for every consumer)"},
	{"nxdomain-cut", Critical, "the new server answers NXDOMAIN for a name that exists (empty non-terminal) on the old servers: RFC 8020 resolvers then deny every name below it"},
	{"negative-differs", Warning, "NODATA on the new server where the old servers answer NXDOMAIN"},
	{"extra", Warning, "the new server serves records that the old servers do not"},
	{"referral-differs", Critical, "a delegation to a child zone has different name servers on the new side"},
	{"ttl-differs", Warning, "the same records are served with a different TTL"},
	{"old-inconsistent", Warning, "the old servers disagree with each other for a name and type (the first usable answer is the reference)"},
	{"wildcard-differs", Critical, "a name that does not exist in the zone (random probe) gets a different answer, so wildcard or NXDOMAIN behaviour changes"},
	{"soa", Info, "SOA serial, primary name server and negative-caching TTL on each side"},
	{"soa-negative-ttl", Warning, "the SOA MINIMUM (negative-caching TTL, RFC 2308) differs between old and new"},
	{"new-serial-drift", Warning, "the new servers serve different SOA serials (zone not fully replicated)"},
	{"new-apex-ns", Warning, "the apex NS RRset served by the new servers does not match the new servers, or still names old servers"},
	{"delegation", Info, "the delegation currently published by the parent zone, with its TTL"},
	{"delegation-not-old", Warning, "the parent does not delegate to the old servers given: the reference may not be what clients see today"},
	{"parent-unavailable", Info, "the parent zone could not be queried: DS and delegation checks skipped"},
	{"dnssec-new-unsigned", Critical, "the parent publishes DS records but the new servers serve no DNSKEY: the zone turns bogus for validating resolvers"},
	{"dnssec-ds-mismatch", Critical, "no DS at the parent matches a DNSKEY served by the new servers: the zone turns bogus"},
	{"dnssec-new-bogus", Critical, "the new servers' DNSKEY or SOA signatures do not validate (missing, expired, wrong key)"},
	{"dnssec-not-cross-signed", Warning, "multi-signer transition (RFC 8901): a provider's zone signing key is missing from the other provider's DNSKEY RRset"},
	{"dnssec-ds-to-publish", Info, "the new servers sign the zone but the parent has no DS: DS records to publish after the switch"},
	{"dnssec-going-unsigned", Info, "the old servers sign the zone, the new ones do not (no DS at the parent)"},
	{"family-skipped", Info, "a server address was not compared because this host has no route to its address family"},
	{"coverage", Info, "how many names and types were compared, and where they came from"},
}

// SeverityOf returns the default severity of a check.
func SeverityOf(id string) Severity {
	for _, c := range Checks {
		if c.ID == id {
			return c.Severity
		}
	}
	return Warning
}

// SortFindings orders findings by decreasing severity, then check, name, type, server.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.Server < b.Server
	})
}
