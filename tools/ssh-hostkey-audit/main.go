// Command ssh-hostkey-audit inventories the SSH host keys and the
// algorithms offered by a fleet of servers, using the pre-authentication
// handshake only, and reports weak algorithms and keys, host certificate
// problems and host key drift against known_hosts or a baseline.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/cli"
)

func main() {
	// SIGINT/SIGTERM stop the scan; reports gathered so far are printed
	// and the exit code is at least 3 (UNKNOWN).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil)
	stop()
	os.Exit(code)
}
