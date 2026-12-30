package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/fakedns"
)

const zoneText = `$ORIGIN example.test.
$TTL 3600
@     IN SOA ns1.old.test. hostmaster 2026123001 7200 900 1209600 300
      IN NS  ns1.old.test.
      IN A   192.0.2.10
www   IN A   192.0.2.10
mail  IN A   192.0.2.25
`

type world struct {
	net  *fakedns.Net
	old  *fakedns.Zone
	new  *fakedns.Zone
	dir  string
	file string
}

func newWorld(t *testing.T) *world {
	w := &world{net: fakedns.NewNet(), dir: t.TempDir()}
	w.old = fakedns.NewZone("example.test.", 2026123001, false).NS("ns1.old.test.")
	w.old.Addr("example.test.", "192.0.2.10").Addr("www.example.test.", "192.0.2.10").Addr("mail.example.test.", "192.0.2.25")
	w.new = w.old.Clone()
	w.new.Remove("example.test.", dnswire.TypeNS)
	w.new.NS("ns1.new.test.")
	w.net.Host("10.0.0.1", w.old)
	w.net.Host("10.0.1.1", w.new)
	w.file = filepath.Join(w.dir, "db.example.test")
	if err := os.WriteFile(w.file, []byte(zoneText), 0o600); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, Env{
		Stdout: &out, Stderr: &errb, Exchanger: w.net, ProbeLabel: "probe",
		Now: func() time.Time { return time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC) },
		LookupHost: func(_ context.Context, h string) ([]netip.Addr, error) {
			switch h {
			case "ns1.old.test":
				return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
			case "ns1.new.test":
				return []netip.Addr{netip.MustParseAddr("10.0.1.1"), netip.MustParseAddr("2001:db8::1")}, nil
			}
			return nil, errors.New("no such host")
		},
		AXFR: func(_ context.Context, s netip.AddrPort, z string) ([]dnswire.RR, error) {
			if s.Addr() != netip.MustParseAddr("10.0.0.1") {
				return nil, errors.New("REFUSED")
			}
			return []dnswire.RR{
				{Name: z, Type: dnswire.TypeSOA, Class: 1}, {Name: "www." + z, Type: dnswire.TypeA, Class: 1},
				{Name: "mail." + z, Type: dnswire.TypeA, Class: 1},
			}, nil
		},
	})
	return code, out.String(), errb.String()
}

func TestUsage(t *testing.T) {
	w := newWorld(t)
	if code, _, e := w.run("--help"); code != ExitOK || !strings.Contains(e, "Exit codes") {
		t.Errorf("help: %d %s", code, e)
	}
	if code, out, _ := w.run("--version"); code != ExitOK || !strings.Contains(out, Version) {
		t.Errorf("version: %d %s", code, out)
	}
	if code, out, _ := w.run("--list-checks"); code != ExitOK || !strings.Contains(out, "dnssec-ds-mismatch") {
		t.Errorf("list: %d", code)
	}
	for _, args := range [][]string{
		{"example.test"},
		{"--old", "10.0.0.1", "example.test"},
		{"--old", "10.0.0.1", "--new", "10.0.1.1"},
		{"--old", "10.0.0.1", "--new", "10.0.1.1", "--axfr", "--names", "x", "example.test"},
		{"--old", "10.0.0.1", "--new", "10.0.1.1", "-4", "-6", "example.test"},
		{"--old", "nosuch.test", "--new", "10.0.1.1", "example.test"},
		{"--old", "10.0.0.1:0x", "--new", "10.0.1.1", "example.test"},
		{"--old", "10.0.0.1", "--new", "10.0.1.1", "--min-severity", "loud", "example.test"},
		{"--old", "10.0.0.1", "--new", "10.0.1.1", "--axfr-from", "10.0.0.1", "example.test"},
		{"--old", "10.0.0.1", "--new", "10.0.1.1", "--parent-server", "parent.test", "example.test"},
	} {
		if code, _, _ := w.run(args...); code != ExitUnknown {
			t.Errorf("%v: exit %d, want %d", args, code, ExitUnknown)
		}
	}
}

func TestReadyWithZoneFile(t *testing.T) {
	w := newWorld(t)
	code, out, e := w.run("--old", "ns1.old.test", "--new", "ns1.new.test", "-4", "--no-parent", "--zone-file", w.file, "example.test")
	if code != ExitOK || !strings.Contains(out, "Verdict: READY") || !strings.Contains(out, "ns1.new.test (10.0.1.1)") {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
	if strings.Contains(out, "2001:db8::1") {
		t.Error("-4 did not drop the IPv6 address")
	}
}

func TestIPv6UnreachableIsSkipped(t *testing.T) {
	w := newWorld(t)
	w.net.Host("2001:db8::1").Behavior = fakedns.Unreachable
	code, out, _ := w.run("--old", "ns1.old.test", "--new", "ns1.new.test", "--no-parent", "example.test")
	if code != ExitOK || !strings.Contains(out, "family-skipped") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestCriticalJSON(t *testing.T) {
	w := newWorld(t)
	w.new.Remove("mail.example.test.", dnswire.TypeA)
	code, out, _ := w.run("--old", "10.0.0.1", "--new", "10.0.1.1", "--no-parent", "--axfr", "--json", "example.test")
	if code != ExitCritical {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var rep struct {
		Status   string `json:"status"`
		Source   string `json:"source"`
		Findings []struct {
			Check, Name, Severity string
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Status != "CRITICAL" || !strings.HasPrefix(rep.Source, "AXFR from 10.0.0.1") || rep.Findings[0].Check != "missing" || rep.Findings[0].Name != "mail.example.test." {
		t.Fatalf("%+v", rep)
	}
}

func TestAXFRRefused(t *testing.T) {
	w := newWorld(t)
	code, _, e := w.run("--old", "10.0.0.1", "--new", "10.0.1.1", "--axfr", "--axfr-from", "10.0.1.1", "example.test")
	if code != ExitUnknown || !strings.Contains(e, "use --zone-file or --names") {
		t.Fatalf("exit %d: %s", code, e)
	}
}

func TestNamesAndMaxPerCheck(t *testing.T) {
	w := newWorld(t)
	for _, n := range []string{"a", "b", "c"} {
		w.old.Addr(n+".example.test.", "192.0.2.1")
	}
	names := filepath.Join(w.dir, "names.txt")
	if err := os.WriteFile(names, []byte("a A\nb A\nc A\n@ A\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := w.run("--old", "10.0.0.1", "--new", "10.0.1.1", "--no-parent", "--names", names, "--max-per-check", "1", "--min-severity", "warning", "example.test")
	if code != ExitCritical || strings.Count(out, "CRITICAL [missing]") != 1 || !strings.Contains(out, "2 more [missing]") || strings.Contains(out, "[coverage]") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestNoReferenceIsUnknown(t *testing.T) {
	w := newWorld(t)
	w.net.Servers[netip.MustParseAddr("10.0.0.1")].Behavior = fakedns.Refuse
	code, out, e := w.run("--old", "10.0.0.1", "--new", "10.0.1.1", "--no-parent", "example.test")
	if code != ExitUnknown || !strings.Contains(e, "nothing to compare") || !strings.Contains(out, "old-unusable") {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
}

func TestFirstNameserver(t *testing.T) {
	p := filepath.Join(t.TempDir(), "resolv.conf")
	_ = os.WriteFile(p, []byte("search x\nnameserver fe80::1%eth0\nnameserver 192.0.2.53\n"), 0o600)
	if got := firstNameserver(p); got != "fe80::1" {
		t.Errorf("got %q", got)
	}
	if got := firstNameserver(filepath.Join(t.TempDir(), "none")); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestClean(t *testing.T) {
	if got := clean("a\x1b[31mb\n"); got != "a?[31mb?" {
		t.Errorf("%q", got)
	}
}
