package source

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
)

func TestZoneFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "db.example.test")
	src := `$TTL 3600
@     IN SOA ns1 hostmaster 1 7200 900 1209600 300
      IN NS  ns1
ns1   IN A   192.0.2.1
WWW   IN CNAME ns1
$GENERATE 1-3 host$ A 192.0.2.$
`
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	es, err := ZoneFile(p, "example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 7 {
		t.Fatalf("%d entries: %v", len(es), es)
	}
	found := false
	for _, e := range es {
		if e.Name == "www.example.test." && e.Type == dnswire.TypeCNAME {
			found = true
		}
	}
	if !found {
		t.Errorf("owner not canonicalised: %v", es)
	}
	if err := os.WriteFile(p, []byte(src+"bad IN A not-an-address\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ZoneFile(p, "example.test", nil); err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("err = %v", err)
	}
	if _, err := ZoneFile(filepath.Join(dir, "missing"), "example.test", nil); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestNames(t *testing.T) {
	in := `# comment
@ MX TXT
www
api.example.test. AAAA ; trailing comment
`
	es, err := Names(strings.NewReader(in), "Example.Test")
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 7 || es[0].Name != "example.test." || es[0].Type != dnswire.TypeMX || es[2].Name != "www.example.test." || es[6].Type != dnswire.TypeAAAA {
		t.Fatalf("%v", es)
	}
	for _, bad := range []string{"www BOGUS\n", "other.test.\n", "", "a..b\n"} {
		if _, err := Names(strings.NewReader(bad), "example.test"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestFromRRs(t *testing.T) {
	es := FromRRs([]dnswire.RR{{Name: "A.Example.Test.", Type: dnswire.TypeA, Class: 1}, {Name: "x.", Type: dnswire.TypeTXT, Class: 3}})
	if len(es) != 1 || es[0].Name != "a.example.test." {
		t.Fatalf("%v", es)
	}
}
