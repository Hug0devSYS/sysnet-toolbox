// Package finding defines the severity scale and the finding type shared by
// every check of ssh-hostkey-audit.
package finding

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Severity of a finding. The order matters: a report's status is the
// highest severity among its findings, except that Unknown only wins over
// OK, Info and Warning (a definite critical problem is never hidden behind
// a check that could not run).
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

// Finding is one result of a check.
type Finding struct {
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Subject  string   `json:"subject,omitempty"`
	Message  string   `json:"message"`
}

// List accumulates findings.
type List []Finding

// Add appends a finding.
func (l *List) Add(check string, sev Severity, subject, format string, args ...any) {
	*l = append(*l, Finding{Check: check, Severity: sev, Subject: subject, Message: fmt.Sprintf(format, args...)})
}

// Status returns the overall status of a set of findings.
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
	default:
		return 0
	}
}
