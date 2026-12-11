// Command ct-watch watches Certificate Transparency for the certificates
// issued for your own domains and flags unexpected issuers (allow-list and
// CAA), names outside your inventory, over-long validity and certificates
// that production does not serve (from tlsaudit reports).
//
// It is read-only: HTTPS GETs to crt.sh / the Cert Spotter API and DNS CAA
// queries to your recursive resolver. It writes only the files named by
// --state and --save.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil)
	stop()
	os.Exit(code)
}
