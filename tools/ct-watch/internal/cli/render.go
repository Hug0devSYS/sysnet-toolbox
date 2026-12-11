package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/audit"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/finding"
)

// clean removes control characters from text that comes from CT logs or
// DNS (names, issuer DNs), so that a crafted certificate cannot inject
// terminal escape sequences.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

func writeText(w io.Writer, rep *audit.Report, verbose bool) {
	scope := "+subdomains"
	if !rep.Subdomains {
		scope = "exact names"
	}
	fmt.Fprintf(w, "ct-watch %s: %s (%s), %d certificate(s)", rep.Version, strings.Join(rep.Domains, ", "), scope, rep.Summary.Certificates)
	if rep.Summary.New > 0 {
		fmt.Fprintf(w, ", %d new", rep.Summary.New)
	}
	fmt.Fprintf(w, " - %s\n", rep.Status)
	if rep.Baseline {
		fmt.Fprintln(w, "First run with this state file: certificates recorded as a baseline, none reported as new.")
	}
	for _, s := range rep.Sources {
		label := s.Source
		if s.Domain != "" {
			label += " " + s.Domain
		}
		if s.Error != "" {
			fmt.Fprintf(w, "  source %-32s ERROR %s\n", label, clean(s.Error))
		} else {
			fmt.Fprintf(w, "  source %-32s %d certificate(s)\n", label, s.Certs)
		}
	}

	certs := append([]*audit.CertReport(nil), rep.Certificates...)
	sort.SliceStable(certs, func(i, j int) bool { return rank(certs[i].Status) > rank(certs[j].Status) })
	shown := 0
	for _, c := range certs {
		if len(c.Findings) == 0 && !verbose {
			continue
		}
		if shown == 0 {
			fmt.Fprintln(w)
		}
		shown++
		tag := ""
		if c.New {
			tag = " [NEW]"
		}
		fmt.Fprintf(w, "%-8s %s%s\n", c.Status, clean(c.Key), tag)
		fmt.Fprintf(w, "         issuer %s\n", clean(c.IssuerLabel()))
		fmt.Fprintf(w, "         valid  %s -> %s\n", c.NotBefore.Format("2006-01-02"), c.NotAfter.Format("2006-01-02"))
		fmt.Fprintf(w, "         names  %s\n", clean(joinShort(c.Watched, 8)))
		if c.Deployment != nil {
			d := string(c.Deployment.Status)
			if len(c.Deployment.Endpoints) > 0 {
				d += " (" + clean(joinShort(c.Deployment.Endpoints, 4)) + ")"
			}
			fmt.Fprintf(w, "         deploy %s\n", d)
		}
		for _, f := range c.Findings {
			fmt.Fprintf(w, "         - [%s] %s: %s\n", strings.ToLower(f.Severity.String()), f.Check, clean(f.Message))
		}
	}
	if hidden := len(certs) - shown; hidden > 0 {
		fmt.Fprintf(w, "\n%d certificate(s) without findings (--verbose lists them).\n", hidden)
	}
	if len(rep.Findings) > 0 {
		fmt.Fprintln(w, "\nGeneral:")
		for _, f := range rep.Findings {
			subj := ""
			if f.Subject != "" {
				subj = " " + clean(f.Subject)
			}
			fmt.Fprintf(w, "  - [%s] %s%s: %s\n", strings.ToLower(f.Severity.String()), f.Check, subj, clean(f.Message))
		}
	}
	s := rep.Summary
	fmt.Fprintf(w, "\nSummary: %d critical, %d warning, %d unknown, %d info\n", s.Critical, s.Warning, s.Unknown, s.Info)
}

func rank(s finding.Severity) int {
	if s == finding.Unknown {
		return int(finding.Warning) + 1
	}
	return int(s)
}

func joinShort(l []string, n int) string {
	if len(l) <= n {
		return strings.Join(l, ", ")
	}
	return fmt.Sprintf("%s (+%d)", strings.Join(l[:n], ", "), len(l)-n)
}
