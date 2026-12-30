package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/cutover"
)

// clean neutralises terminal control characters coming from the network
// (error strings, server labels); record data is already escaped by the
// wire decoder.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

const maxValues = 8

func renderText(w io.Writer, rep *cutover.Report, min cutover.Severity, maxPer int) {
	fmt.Fprintf(w, "dns-cutover-check %s  %s\n", rep.Zone, rep.Status)
	fmt.Fprintf(w, "  old: %s\n", clean(strings.Join(rep.Old, ", ")))
	fmt.Fprintf(w, "  new: %s\n", clean(strings.Join(rep.New, ", ")))
	if d := rep.Delegation; d != nil {
		ds := "no DS"
		if !d.DSKnown {
			ds = "DS unknown"
		} else if len(d.DS) > 0 {
			ds = fmt.Sprintf("%d DS (TTL %d)", len(d.DS), d.DSTTL)
		}
		fmt.Fprintf(w, "  delegation (%s via %s): %s, TTL %d, %s\n", d.Parent, d.Server, strings.Join(d.NS, " "), d.NSTTL, ds)
	}
	fmt.Fprintf(w, "  compared: %d queries from %s\n", rep.Queries, clean(rep.Source))

	perCheck := map[string]int{}
	hidden := map[string]int{}
	var order []string
	for _, f := range rep.Findings {
		if f.Severity < min {
			continue
		}
		perCheck[f.Check]++
		if maxPer > 0 && perCheck[f.Check] > maxPer {
			if hidden[f.Check] == 0 {
				order = append(order, f.Check)
			}
			hidden[f.Check]++
			continue
		}
		where := f.Name
		if f.Type != "" {
			where += " " + f.Type
		}
		if f.Server != "" {
			where += " @ " + f.Server
		}
		fmt.Fprintf(w, "\n%-8s [%s] %s\n         %s\n", strings.ToUpper(f.Severity.String()), f.Check, clean(where), clean(f.Message))
		if len(f.Old) > 0 {
			fmt.Fprintf(w, "         old: %s\n", clean(values(f.Old)))
		}
		if len(f.New) > 0 {
			fmt.Fprintf(w, "         new: %s\n", clean(values(f.New)))
		}
	}
	for _, c := range order {
		fmt.Fprintf(w, "\n         ... %d more [%s] finding(s) (--max-per-check 0 or --json for all)\n", hidden[c], c)
	}
	crit := 0
	for _, f := range rep.Findings {
		if f.Severity == cutover.Critical {
			crit++
		}
	}
	fmt.Fprintln(w)
	switch rep.Status {
	case "CRITICAL":
		fmt.Fprintf(w, "Verdict: NOT READY - switching the delegation now breaks %d thing(s) listed as CRITICAL.\n", crit)
	case "WARNING":
		fmt.Fprintln(w, "Verdict: READY WITH WARNINGS - nothing breaks, but behaviour changes (see WARNING).")
	default:
		fmt.Fprintln(w, "Verdict: READY - the new servers answer like the old ones for everything compared.")
	}
}

func values(v []string) string {
	if len(v) <= maxValues {
		return strings.Join(v, " | ")
	}
	return strings.Join(v[:maxValues], " | ") + fmt.Sprintf(" | ... (%d more)", len(v)-maxValues)
}
