package lint

import (
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/dnsname"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/zone"
)

// FuzzLint feeds arbitrary zone files through the parser and every check:
// nothing may panic, whatever the input.
func FuzzLint(f *testing.F) {
	f.Add(header + "www CNAME web\nweb A 192.0.2.1\nsub NS ns.sub\n")
	f.Add("$GENERATE 1-3 ${0,2,n} PTR h$\n$INCLUDE x\n@ ( SOA \"a\" b ) ;\n")
	f.Add("$TTL 1\n@ RRSIG A 8 2 1 20270101000000 1 1 . AA\n@ DS 1 1 1 00\n* MX 0 .\n")
	f.Add("\\# 0\n a\\0 TYPE1 \\# 4 c0000201\n")
	o := dnsname.MustParse("example.com.")
	rev := dnsname.MustParse("2.0.192.in-addr.arpa.")
	f.Fuzz(func(t *testing.T, src string) {
		r1 := zone.ParseString("f.zone", src, zone.Options{Origin: o, NoInclude: true, MaxRecords: 2000, MaxGenerate: 100})
		r2 := zone.ParseString("r.zone", src, zone.Options{Origin: rev, NoInclude: true, MaxRecords: 2000, MaxGenerate: 100})
		Lint([]*Input{{Path: "f.zone", Origin: o, Res: r1, Prev: r2}, {Path: "r.zone", Origin: rev, Res: r2}}, Config{Now: now})
	})
}
