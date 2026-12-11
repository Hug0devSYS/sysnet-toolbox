package cli

import (
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/dnswire"
)

// startDNS runs a loopback UDP recursive-resolver stand-in that answers CAA
// queries from a table (NXDOMAIN for unknown names), so that the real
// stub resolver, transport and CAA wire decoding are exercised end to end.
func startDNS(t *testing.T, caa map[string][]*dnswire.CAA) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback UDP: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := dnswire.Unpack(buf[:n])
			if err != nil || len(q.Question) != 1 {
				continue
			}
			name := dnswire.CanonicalName(q.Question[0].Name)
			r := &dnswire.Msg{Header: dnswire.Header{ID: q.ID, Response: true, RecursionDesired: true, RecursionAvailable: true}, Question: q.Question}
			recs, ok := caa[name]
			switch {
			case !ok:
				r.Rcode = dnswire.RcodeNXDomain
				r.Authority = []dnswire.RR{{Name: "example.com.", Type: dnswire.TypeSOA, Class: dnswire.ClassINET, TTL: 60,
					Data: &dnswire.SOA{MName: "ns.example.com.", RName: "h.example.com.", Serial: 1, Refresh: 1, Retry: 1, Expire: 1, Minimum: 60}}}
			case q.Question[0].Type == dnswire.TypeCAA:
				for _, c := range recs {
					r.Answer = append(r.Answer, dnswire.RR{Name: name, Type: dnswire.TypeCAA, Class: dnswire.ClassINET, TTL: 60, Data: c})
				}
			}
			b, err := r.Pack()
			if err == nil {
				pc.WriteTo(b, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestCAAOverRealDNS(t *testing.T) {
	_, srv, deps, dir := setup(t)
	deps.Resolver = nil
	addr := startDNS(t, map[string][]*dnswire.CAA{
		"example.com.":      {{Tag: "issue", Value: "letsencrypt.org"}, {Tag: "issue", Value: "sectigo.com; account=1"}},
		"shop.example.com.": {},
	})
	code, out, stderr := run(t, deps, "--json", "--crtsh-url", srv.URL+"/", "--resolver", addr, "--timeout", "5s", "example.com")
	if code == ExitUnknown {
		t.Fatalf("exit %d: %s\n%s", code, stderr, out)
	}
	r := decode(t, out)
	if checksOf(r, "serial:5")["caa"] != "" {
		t.Fatalf("Sectigo is authorised by CAA: %v", checksOf(r, "serial:5"))
	}
	for _, f := range r.Findings {
		if f.Check == "no-caa" || (f.Check == "caa" && f.Severity == "unknown") {
			t.Fatalf("unexpected %+v", f)
		}
	}
	// Unreachable resolver: CAA errors are UNKNOWN, never silently OK.
	code, out, _ = run(t, deps, "--json", "--crtsh-url", srv.URL+"/", "--resolver", "127.0.0.1:9", "--timeout", "1s", "--policy", filepath.Join(dir, "policy.json"))
	if code != ExitCritical || !strings.Contains(out, `"check": "caa"`) {
		t.Fatalf("exit %d (critical issuer finding must still win)\n%s", code, out)
	}
}
