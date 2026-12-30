// Command dns-cutover-check compares what the current and the future
// authoritative servers of a DNS zone answer, name by name and type by type,
// and reports what would break when the delegation is switched: missing or
// different records, wildcard and CNAME behaviour, delegations, SOA/NS and
// the DNSSEC transition (DS at the parent against the new provider's keys).
//
// It only sends DNS queries and never changes anything.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(os.Args[1:], cli.Env{Ctx: ctx})
	stop()
	os.Exit(code)
}
