package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/audit"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/finding"
)

func renderText(w io.Writer, reports []*audit.Report) {
	counts := map[finding.Severity]int{}
	for i, r := range reports {
		if i > 0 {
			fmt.Fprintln(w)
		}
		counts[r.Status]++
		sw := ""
		for _, a := range r.Addresses {
			if a.Software != "" {
				sw = a.Software
				if a.Comments != "" {
					sw += " " + a.Comments
				}
				break
			}
		}
		var addrs []string
		for _, a := range r.Addresses {
			if a.Address != "" {
				addrs = append(addrs, a.Address)
			}
		}
		fmt.Fprintf(w, "%s  %s", r.Target, r.Status)
		if sw != "" {
			fmt.Fprintf(w, "  %s", sw)
		}
		if len(addrs) > 0 && !(len(addrs) == 1 && addrs[0] == r.Target) {
			fmt.Fprintf(w, "  [%s]", strings.Join(addrs, ", "))
		}
		fmt.Fprintln(w)
		if len(r.HostKeys) > 0 {
			fmt.Fprintln(w, "  host keys:")
			for _, k := range r.HostKeys {
				if k.Key() == nil {
					fmt.Fprintf(w, "    %-34s  not collected: %s\n", k.Algorithm, k.Error)
					continue
				}
				state := "verified"
				if !k.Verified {
					state = "SIGNATURE NOT VERIFIED"
				}
				fmt.Fprintf(w, "    %-34s %5d  %s  %s\n", k.Algorithm, k.Bits, k.Fingerprint, state)
				if c := k.Certificate; c != nil {
					fmt.Fprintf(w, "      cert %q serial %d, principals %s, valid until %s, CA %s %s\n",
						c.KeyID, c.Serial, strings.Join(c.Principals, ","), c.ValidBefore, c.CAType, c.CAFingerprint)
				}
			}
		}
		if len(r.Findings) > 0 {
			fmt.Fprintln(w, "  findings:")
			for _, f := range r.Findings {
				fmt.Fprintf(w, "    %-8s %-13s %s\n", f.Severity, f.Check, f.Message)
			}
		}
	}
	if len(reports) > 1 {
		fmt.Fprintf(w, "\n%d servers: %d critical, %d unknown, %d warning, %d ok\n", len(reports),
			counts[finding.Critical], counts[finding.Unknown], counts[finding.Warning], counts[finding.OK])
		var bad []string
		for _, r := range sortedReports(reports) {
			if r.Status == finding.Critical {
				bad = append(bad, r.Target)
			}
		}
		if len(bad) > 0 {
			fmt.Fprintf(w, "critical: %s\n", strings.Join(bad, ", "))
		}
	}
}
