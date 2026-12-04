package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/audit"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/finding"
)

func renderText(w io.Writer, r *audit.Report) {
	sec := "unsigned or not validated"
	if r.DNSSEC {
		sec = "validated"
	}
	fmt.Fprintf(w, "%s  %s  (%.1fs, %d DNS queries, DNSSEC: %s)\n", r.Domain, r.Status, r.Duration, r.Queries, sec)
	line := func(label, format string, a ...any) {
		fmt.Fprintf(w, "  %-8s %s\n", label, fmt.Sprintf(format, a...))
	}
	switch {
	case r.NullMX:
		line("MX", "null MX (no inbound mail)")
	case len(r.MX) == 0:
		line("MX", "-")
	}
	for _, h := range r.MX {
		extra := ""
		if len(h.Addresses) > 0 {
			extra = " (" + strings.Join(h.Addresses, ", ") + ")"
		}
		if h.DANE != "" {
			extra += " [DANE " + h.DANE + "]"
		}
		if h.SMTP != nil {
			switch {
			case h.SMTP.Error != "" && !h.SMTP.STARTTLS:
				extra += " [SMTP probe failed]"
			case !h.SMTP.STARTTLS:
				extra += " [no STARTTLS]"
			default:
				extra += " [" + h.SMTP.TLSVersion + "]"
			}
		}
		pref := fmt.Sprintf("%d ", h.Preference)
		if r.ImplicitMX {
			pref = "implicit "
		}
		line("MX", "%s%s%s", pref, h.Host, extra)
	}
	if s := r.SPF; s != nil {
		if s.Record == "" {
			line("SPF", "-")
		} else {
			line("SPF", "%s  (lookups %d/10, void %d/2)", s.Record, s.Lookups, s.VoidLookups)
		}
	}
	if d := r.DMARC; d != nil {
		switch {
		case d.Record == "":
			line("DMARC", "-")
		case d.FoundAt != r.Domain:
			line("DMARC", "%s  (inherited from %s, effective p=%s)", d.Record, d.FoundAt, d.Effective)
		default:
			line("DMARC", "%s", d.Record)
		}
	}
	if k := r.DKIM; k != nil {
		var parts []string
		for _, key := range k.Keys {
			switch {
			case key.Error != "":
				parts = append(parts, key.Selector+" (invalid)")
			case key.Revoked:
				parts = append(parts, key.Selector+" (revoked)")
			default:
				parts = append(parts, fmt.Sprintf("%s (%s %d)", key.Selector, key.KeyType, key.Bits))
			}
		}
		if len(parts) == 0 {
			parts = []string{fmt.Sprintf("- (%d selectors tried)", k.Probed)}
		}
		line("DKIM", "%s", strings.Join(parts, ", "))
	}
	if m := r.MTASTS; m != nil {
		switch {
		case m.Policy != nil && m.TXT != "":
			line("MTA-STS", "%s, max_age %d, mx: %s (id %s)", m.Policy.Mode, m.Policy.MaxAge, strings.Join(m.Policy.MX, " "), m.ID)
		case m.TXT != "":
			line("MTA-STS", "%s (policy unusable)", m.TXT)
		default:
			line("MTA-STS", "-")
		}
		if m.TLSRPT != "" {
			line("TLS-RPT", "%s", m.TLSRPT)
		} else {
			line("TLS-RPT", "-")
		}
	}
	shown := 0
	for _, f := range r.Findings {
		if f.Severity == finding.OK {
			continue
		}
		if shown == 0 {
			fmt.Fprintln(w, "  findings:")
		}
		shown++
		subj := ""
		if f.Subject != "" && f.Subject != r.Domain {
			subj = f.Subject + ": "
		}
		fmt.Fprintf(w, "    %s  %-8s %s%s\n", audit.Tag(f.Severity), f.Check, subj, f.Message)
	}
	fmt.Fprintln(w)
}
