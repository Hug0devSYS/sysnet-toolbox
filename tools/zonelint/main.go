// Command zonelint checks DNS zone files offline before they are deployed:
// syntax, SOA and NS sanity, CNAME conflicts, delegations and glue, dangling
// in-zone targets, TTLs, DNSSEC signature validity, forward/reverse
// consistency and SOA serial increments against the previous git revision.
//
// It never sends anything on the network.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil)
	stop()
	os.Exit(code)
}
