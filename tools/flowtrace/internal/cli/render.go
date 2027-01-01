package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace/internal/trace"
)

const (
	cReset  = "\033[0m"
	cBold   = "\033[1m"
	cRed    = "\033[31m"
	cYellow = "\033[33m"
	cGreen  = "\033[32m"
	cCyan   = "\033[36m"
	cGrey   = "\033[90m"
)

var sevLabel = map[trace.Severity]string{
	trace.SevOK: "OK", trace.SevInfo: "INFO", trace.SevWarning: "WARN", trace.SevCritical: "CRIT", trace.SevUnknown: "UNKN",
}

var statusLabel = map[trace.Severity]string{
	trace.SevOK: "OK", trace.SevInfo: "OK", trace.SevWarning: "WARNING", trace.SevCritical: "CRITICAL", trace.SevUnknown: "UNKNOWN",
}

func sevColor(s trace.Severity) string {
	switch s {
	case trace.SevOK:
		return cGreen
	case trace.SevInfo:
		return cCyan
	case trace.SevWarning:
		return cYellow
	case trace.SevCritical:
		return cRed
	}
	return cGrey
}

func flowList(fl []string) string {
	const show = 4
	if len(fl) <= show {
		return strings.Join(fl, ", ")
	}
	return strings.Join(fl[:show], ", ") + fmt.Sprintf(", +%d", len(fl)-show)
}

func rtt(h trace.PathHop) string {
	if h.Answered == 0 {
		return ""
	}
	if h.RTTMax-h.RTTMin < 0.05 {
		return fmt.Sprintf("%.2f ms", h.RTTAvg)
	}
	return fmt.Sprintf("%.2f ms (%.2f-%.2f)", h.RTTAvg, h.RTTMin, h.RTTMax)
}

// WriteText renders one report for humans.
func WriteText(w io.Writer, r *trace.Report, color bool) {
	paint := func(c, s string) string {
		if !color {
			return s
		}
		return c + s + cReset
	}
	var meta []string
	if r.Address != "" && r.Address != r.Target {
		meta = append(meta, r.Address)
	}
	if r.Family != "" {
		meta = append(meta, map[string]string{"ipv4": "IPv4", "ipv6": "IPv6"}[r.Family])
	}
	switch {
	case r.Method == "udp":
		meta = append(meta, fmt.Sprintf("udp/%d", r.DstPort))
	case r.Method != "":
		meta = append(meta, r.Method)
	}
	if r.ProbeSize > 0 {
		meta = append(meta, fmt.Sprintf("%d bytes", r.ProbeSize))
	}
	head := r.Target
	if len(meta) > 0 {
		head += " (" + strings.Join(meta, ", ") + ")"
	}
	fmt.Fprintf(w, "%s  %s  %s\n", paint(cBold, head), paint(sevColor(r.Status), statusLabel[r.Status]), r.Summary)
	if r.Route != nil && r.Route.Local.IsValid() {
		line := "  from " + r.Route.Local.String()
		if r.Route.Interface != "" {
			line += " via " + r.Route.Interface
		}
		if r.Route.IfMTU > 0 {
			line += fmt.Sprintf(", interface MTU %d", r.Route.IfMTU)
		}
		fmt.Fprintln(w, paint(cGrey, line))
	}

	for _, p := range r.Paths {
		state := paint(cGreen, "target reached")
		switch {
		case p.Reached && p.TargetTTL > 0:
			state = paint(cGreen, fmt.Sprintf("target reached in %d hops", p.TargetTTL))
		case p.Reached:
			state = paint(cGreen, "target reached (with full-TTL probes)")
		case p.Stop == trace.StopRejected:
			state = paint(cRed, "REJECTED")
		case p.LastTTL > 0:
			state = paint(cRed, fmt.Sprintf("NOT REACHED, last answer hop %d (%s)", p.LastTTL, p.LastAddr))
		default:
			state = paint(cRed, "NOT REACHED, no answer")
		}
		fmt.Fprintf(w, "\n  %s, %d flow(s) [%s]: %s\n", paint(cBold, fmt.Sprintf("path %d", p.ID)), len(p.Flows), flowList(p.Flows), state)
		for _, h := range p.Hops {
			addr := h.Addr
			if addr == "" {
				addr = paint(cGrey, "*")
			}
			if len(h.Others) > 0 {
				addr += paint(cYellow, " | "+strings.Join(h.Others, " | "))
			}
			extra := ""
			if h.Target {
				extra = paint(cGreen, "  target")
			}
			if h.Detail != "" {
				extra += paint(cRed, "  "+h.Detail)
			}
			loss := ""
			if h.Sent > 0 && h.Answered < h.Sent && h.Answered > 0 {
				loss = paint(cGrey, fmt.Sprintf("  %d/%d answered", h.Answered, h.Sent))
			}
			fmt.Fprintf(w, "    %3d  %-40s %s%s%s\n", h.TTL, addr, rtt(h), loss, extra)
		}
		if m := p.MTU; m != nil {
			line := fmt.Sprintf("    path MTU %d (%s)", m.PMTU, m.State)
			c := cGreen
			switch m.State {
			case trace.MTUBlackHole:
				c = cRed
				if b := m.BlackHole; b != nil {
					line += fmt.Sprintf(": %d-byte packets lost between hop %d and hop %d", b.Size, b.AfterTTL, b.BeforeTTL)
				}
			case trace.MTUFiltered, trace.MTUUnstable, trace.MTUUnknown:
				c = cYellow
			case trace.MTUWorking:
				line += fmt.Sprintf(", signalled by %s", m.SignalledBy)
			}
			fmt.Fprintln(w, paint(c, line))
		}
	}

	var split []string
	for _, fo := range r.Fanouts {
		if len(fo.Successors) < 2 {
			continue
		}
		from := fmt.Sprintf("hop %d %s", fo.TTL, fo.Addr)
		if fo.TTL == 0 {
			from = "this host"
		}
		split = append(split, fmt.Sprintf("    %s -> %s  (%d flows)", from, strings.Join(fo.Successors, " | "), fo.Flows))
	}
	if len(split) > 0 {
		fmt.Fprintf(w, "\n  %s\n%s\n", paint(cBold, "load balancing"), strings.Join(split, "\n"))
	}

	if len(r.Findings) > 0 {
		fmt.Fprintln(w)
	}
	for _, f := range r.Findings {
		fmt.Fprintf(w, "  %s %-15s %s\n", paint(sevColor(f.Severity), fmt.Sprintf("%-4s", sevLabel[f.Severity])), f.Code, f.Message)
	}
	if r.ProbesSent > 0 {
		fmt.Fprintln(w, paint(cGrey, fmt.Sprintf("  %d probes in %.1f s", r.ProbesSent, r.DurationMS/1000)))
	}
}
