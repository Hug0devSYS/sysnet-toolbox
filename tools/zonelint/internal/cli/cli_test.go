package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const good = `$TTL 1h
$ORIGIN example.com.
@ SOA ns1 hostmaster 2026122301 3h 15m 2w 1h
  NS ns1
  NS ns2
ns1 A 192.0.2.1
ns2 A 192.0.2.2
www A 192.0.2.10
`

func write(t *testing.T, dir, name, s string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	deps := &Deps{Now: func() time.Time { return time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC) }}
	code := Run(context.Background(), args, &out, &errb, deps)
	return code, out.String(), errb.String()
}

func TestExitCodes(t *testing.T) {
	dir := t.TempDir()
	ok := write(t, dir, "example.com.zone", good)
	warn := write(t, dir, "warn.zone", good+"old CNAME gone\n")
	crit := write(t, dir, "crit.zone", good+"www TXT \"x\"\nwww2 CNAME www\nwww2 A 192.0.2.3\n")
	if code, out, _ := runCLI(t, ok); code != 0 || !strings.Contains(out, "example.com. (serial 2026122301, 6 records): OK") {
		t.Fatalf("ok: %d %q", code, out)
	}
	if code, out, _ := runCLI(t, warn); code != 1 || !strings.Contains(out, "[target-missing]") {
		t.Fatalf("warn: %d %q", code, out)
	}
	if code, out, _ := runCLI(t, crit, warn, ok); code != 2 || !strings.Contains(out, "3 zones: 1 critical, 1 warning, 1 ok") {
		t.Fatalf("crit: %d %q", code, out)
	}
	if code, _, errs := runCLI(t, filepath.Join(dir, "missing.example.com.zone")); code != 3 || !strings.Contains(errs, "no such file") {
		t.Fatalf("missing file: %d %q", code, errs)
	}
}

func TestOriginSources(t *testing.T) {
	dir := t.TempDir()
	noOrigin := strings.Replace(good, "$ORIGIN example.com.\n", "", 1)
	byName := write(t, dir, "db.example.org", strings.ReplaceAll(noOrigin, "hostmaster", "hm"))
	code, out, _ := runCLI(t, byName)
	if code != 0 || !strings.Contains(out, "example.org. (serial") || !strings.Contains(out, "origin from file name") {
		t.Fatalf("file name: %d %q", code, out)
	}
	anon := write(t, dir, "zonefile", noOrigin)
	if code, _, errs := runCLI(t, anon); code != 3 || !strings.Contains(errs, "cannot determine the zone origin") {
		t.Fatalf("anonymous: %d %q", code, errs)
	}
	if code, out, _ := runCLI(t, anon+"=example.net"); code != 0 || !strings.Contains(out, "example.net.") {
		t.Fatalf("explicit: %d %q", code, out)
	}
	if code, out, _ := runCLI(t, "--origin", "example.net.", anon); code != 0 || !strings.Contains(out, "example.net.") {
		t.Fatalf("--origin: %d %q", code, out)
	}
	if code, _, _ := runCLI(t, "--origin", "x.", anon, byName); code != 3 {
		t.Fatal("--origin with two files must fail")
	}
}

func TestJSONAndFilters(t *testing.T) {
	dir := t.TempDir()
	f := write(t, dir, "example.com.zone", good+"z 0 TXT \"x\"\nold CNAME gone\n")
	code, out, _ := runCLI(t, "--json", f)
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	var reps []map[string]any
	if err := json.Unmarshal([]byte(out), &reps); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if len(reps) != 1 || reps[0]["origin"] != "example.com." || reps[0]["status"] != "warning" || reps[0]["origin_from"] != "$ORIGIN" {
		t.Fatalf("report: %v", reps)
	}
	fs := reps[0]["findings"].([]any)
	if len(fs) != 2 {
		t.Fatalf("findings: %v", fs)
	}
	first := fs[0].(map[string]any)
	if first["check"] != "target-missing" || first["line"].(float64) != 10 || first["severity"] != "warning" {
		t.Fatalf("first finding: %v", first)
	}
	// -q hides info but keeps the exit code.
	_, out, _ = runCLI(t, "-q", "--format", "json", f)
	if strings.Contains(out, "ttl-range") || !strings.Contains(out, "target-missing") {
		t.Fatalf("-q: %s", out)
	}
	code, out, _ = runCLI(t, "--disable", "target-missing", f)
	if code != 0 || strings.Contains(out, "target-missing") {
		t.Fatalf("--disable: %d %s", code, out)
	}
}

func TestGitHubFormat(t *testing.T) {
	dir := t.TempDir()
	f := write(t, dir, "example.com.zone", good+"bad A 1.2.3\nold CNAME gone\n")
	code, out, _ := runCLI(t, "--format", "github", f)
	if code != 2 {
		t.Fatalf("code %d", code)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "::error file="+f+",line=9,title=zonelint syntax::") ||
		!strings.HasPrefix(lines[1], "::warning file=") {
		t.Fatalf("annotations:\n%s", out)
	}
	if ghProp("a:b,c%\n") != "a%3Ab%2Cc%25%0A" {
		t.Fatal("ghProp escaping")
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--format", "xml", "x"},
		{"--disable", "nope", "x"},
		{"--sig-warn", "-1d", "x"},
		{"--ttl-max", "0", "x"},
		{"--now", "yesterday", "x"},
		{"--min-severity", "loud", "x"},
		{"--previous", "a", "--git-rev", "HEAD", "x"},
		{"--max-records", "0", "x"},
	} {
		if code, _, _ := runCLI(t, args...); code != 3 {
			t.Errorf("%v: exit %d, want 3", args, code)
		}
	}
	if code, out, _ := runCLI(t, "--version"); code != 0 || !strings.HasPrefix(out, "zonelint ") {
		t.Fatal("--version")
	}
	if code, out, _ := runCLI(t, "--list-checks"); code != 0 || !strings.Contains(out, "glue-missing") {
		t.Fatal("--list-checks")
	}
	if code, _, _ := runCLI(t, "--help"); code != 0 {
		t.Fatal("--help")
	}
}

func TestPreviousFile(t *testing.T) {
	dir := t.TempDir()
	old := write(t, dir, "old.zone", good)
	cur := write(t, dir, "example.com.zone", good+"new A 192.0.2.50\n")
	code, out, _ := runCLI(t, "--previous", old, cur)
	if code != 2 || !strings.Contains(out, "serial is still 2026122301") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestGitRevision(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	git("config", "user.email", "t@example.com")
	git("config", "user.name", "t")
	git("config", "commit.gpgsign", "false")
	f := write(t, dir, "example.com.zone", strings.Replace(good, "www A", "$INCLUDE hosts.inc\nwww A", 1))
	write(t, dir, "hosts.inc", "h1 A 192.0.2.101\n")
	git("add", ".")
	git("commit", "-q", "-m", "init")

	// Only the included file changes: the serial check must see it.
	write(t, dir, "hosts.inc", "h1 A 192.0.2.101\nh2 A 192.0.2.102\n")
	code, out, _ := runCLI(t, "--git-rev", "HEAD", f)
	if code != 2 || !strings.Contains(out, "1 record(s) added, 0 removed") {
		t.Fatalf("include change: %d %s", code, out)
	}
	write(t, dir, "example.com.zone", strings.Replace(strings.Replace(good, "www A", "$INCLUDE hosts.inc\nwww A", 1), "2026122301", "2026122302", 1))
	if code, out, _ := runCLI(t, "--git-rev", "HEAD", f); code != 0 {
		t.Fatalf("incremented: %d %s", code, out)
	}
	n := write(t, dir, "example.net.zone", strings.ReplaceAll(good, "example.com.", "example.net."))
	if code, out, _ := runCLI(t, "--git-rev", "HEAD", n); code != 0 || !strings.Contains(out, "not present in HEAD") {
		t.Fatalf("new file: %d %s", code, out)
	}
	if code, out, _ := runCLI(t, "--git-rev", "nope", f); code != 3 || !strings.Contains(out, "unknown git revision") {
		t.Fatalf("bad rev: %d %s", code, out)
	}
}

// The README example output comes from testdata/.
func TestReadmeExample(t *testing.T) {
	code, out, _ := runCLI(t, "../../testdata/example.com.zone", "../../testdata/2.0.192.in-addr.arpa.zone")
	if code != 2 {
		t.Fatalf("exit %d", code)
	}
	for _, s := range []string{"[target-ip]", "[txt-policy]", "[cname]", "[glue-missing]", "[soa-timers]", "[soa-rname]",
		"[missing-dot]", "[glue-unused]", "[occluded]", "[ptr-missing]", "[ptr-mismatch]", "origin from file name", "2 zones: 1 critical, 1 warning"} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}
}
