// Command mail-dns-audit audits the mail-related DNS of a domain in one
// pass: MX, SPF (including the 10-lookup limit), DMARC, DKIM keys, MTA-STS
// and its policy file, TLS-RPT and DANE TLSA records, optionally matched
// against the certificate each MX host presents with STARTTLS.
//
// It is read-only: DNS queries, one HTTPS GET per domain and, with --smtp,
// an EHLO/STARTTLS/QUIT dialog per MX host.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/cli"
)

func main() {
	// SIGINT/SIGTERM stop the audit; reports gathered so far are printed
	// and the exit code is at least 3 (UNKNOWN).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil)
	stop()
	os.Exit(code)
}
