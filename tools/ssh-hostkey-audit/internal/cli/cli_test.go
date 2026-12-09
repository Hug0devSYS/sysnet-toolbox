package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/baseline"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshkey"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshtest"
)

// lab maps fake addresses (192.0.2.x:22) to in-process servers and
// names to addresses.
type lab struct {
	routes map[string]string
	names  map[string][]netip.Addr
}

func (l *lab) deps() *Deps {
	return &Deps{
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			real, ok := l.routes[addr]
			if !ok {
				return nil, errors.New("connection refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, network, real)
		},
		Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			if a, ok := l.names[host]; ok {
				return a, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		},
		Now: func() time.Time { return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) },
	}
}

func newLab(t *testing.T) *lab {
	good := &sshtest.Server{HostKeys: map[string]*sshtest.Key{
		"ssh-ed25519":  sshtest.NewKey(t, sshtest.GenKey(t, "ed25519")),
		"rsa-sha2-512": sshtest.NewKey(t, sshtest.GenKey(t, "rsa3072")),
	}}
	clone := &sshtest.Server{HostKeys: map[string]*sshtest.Key{"ssh-ed25519": sshtest.NewKey(t, sshtest.GenKey(t, "ed25519"))}}
	weak := &sshtest.Server{
		Kex:     []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"},
		Ciphers: []string{"aes128-cbc", "3des-cbc"}, MACs: []string{"hmac-sha1"},
		HostKeys: map[string]*sshtest.Key{"ssh-rsa": sshtest.NewKey(t, sshtest.GenKey(t, "rsa1024"))},
	}
	other := &sshtest.Server{HostKeys: map[string]*sshtest.Key{"ssh-ed25519": sshtest.NewKey(t, sshtest.GenKey(t, "ed25519#other"))}}
	return &lab{
		routes: map[string]string{
			"192.0.2.1:22":     good.Start(t),
			"192.0.2.2:22":     clone.Start(t),
			"192.0.2.3:22":     weak.Start(t),
			"192.0.2.4:22":     other.Start(t),
			"[2001:db8::1]:22": good.Start(t),
		},
		names: map[string][]netip.Addr{
			"good.example.net": {netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
			"lb.example.net":   {netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.4")},
			"weak.example.net": {netip.MustParseAddr("192.0.2.3")},
		},
	}
}

func run(t *testing.T, l *lab, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(context.Background(), args, &out, &errb, l.deps())
	return code, out.String(), errb.String()
}

func TestExitCodesAndText(t *testing.T) {
	l := newLab(t)
	code, out, _ := run(t, l, "good.example.net")
	if code != ExitOK || !strings.Contains(out, "good.example.net:22  OK") || !strings.Contains(out, "rsa-sha2-512") {
		t.Fatalf("good: %d\n%s", code, out)
	}
	code, out, _ = run(t, l, "weak.example.net", "--min-rsa-bits", "2048")
	if code != ExitCritical || !strings.Contains(out, "RSA host key of 1024 bits") || !strings.Contains(out, "3des-cbc") {
		t.Fatalf("weak: %d\n%s", code, out)
	}
	code, out, _ = run(t, l, "192.0.2.99", "--timeout", "1s")
	if code != ExitUnknown || !strings.Contains(out, "UNKNOWN") {
		t.Fatalf("refused: %d\n%s", code, out)
	}
	code, out, _ = run(t, l, "nx.example.net")
	if code != ExitUnknown || !strings.Contains(out, "no such host") {
		t.Fatalf("nxdomain: %d\n%s", code, out)
	}
	// Critical wins over unknown; summary lists the critical servers.
	code, out, _ = run(t, l, "weak.example.net", "192.0.2.99", "good.example.net")
	if code != ExitCritical || !strings.Contains(out, "3 servers: 1 critical, 1 unknown, 0 warning, 1 ok") || !strings.Contains(out, "critical: weak.example.net:22") {
		t.Fatalf("mixed: %d\n%s", code, out)
	}
}

func TestJSONAndSharedKeys(t *testing.T) {
	l := newLab(t)
	code, out, _ := run(t, l, "--json", "192.0.2.1", "192.0.2.2", "--ignore", "post-quantum")
	if code != ExitWarning {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var reps []struct {
		Target   string
		Status   string
		HostKeys []struct {
			Algorithm   string
			Fingerprint string
			Verified    bool   `json:"signature_verified"`
			PublicKey   string `json:"public_key"`
		} `json:"host_keys"`
		Findings []struct{ Check, Severity, Message string }
	}
	if err := json.Unmarshal([]byte(out), &reps); err != nil {
		t.Fatal(err)
	}
	if len(reps) != 2 || reps[0].Status != "warning" || len(reps[0].HostKeys) != 2 || !reps[0].HostKeys[0].Verified {
		t.Fatalf("%+v", reps)
	}
	found := false
	for _, f := range reps[1].Findings {
		found = found || (f.Check == "shared-key" && strings.Contains(f.Message, "192.0.2.1:22"))
	}
	if !found {
		t.Fatalf("shared key not reported: %+v", reps[1].Findings)
	}
}

func TestAllAddressesAndFamily(t *testing.T) {
	l := newLab(t)
	code, out, _ := run(t, l, "--all-addresses", "lb.example.net")
	if code != ExitWarning || !strings.Contains(out, "different ssh-ed25519 keys") {
		t.Fatalf("lb: %d\n%s", code, out)
	}
	code, out, _ = run(t, l, "--family", "6", "--json", "good.example.net")
	if code != ExitOK || !strings.Contains(out, `"address": "[2001:db8::1]:22"`) {
		t.Fatalf("family 6: %d\n%s", code, out)
	}
	code, out, _ = run(t, l, "--family", "6", "weak.example.net")
	if code != ExitUnknown || !strings.Contains(out, "no IPv6 address") {
		t.Fatalf("no v6: %d\n%s", code, out)
	}
}

func TestKnownHostsRoundTrip(t *testing.T) {
	l := newLab(t)
	dir := t.TempDir()
	kh := filepath.Join(dir, "known_hosts")
	if code, _, errs := run(t, l, "--write-known-hosts", kh, "good.example.net"); code != ExitOK {
		t.Fatalf("write: %d %s", code, errs)
	}
	b, _ := os.ReadFile(kh)
	if !strings.Contains(string(b), "good.example.net,192.0.2.1 ssh-ed25519 ") {
		t.Fatalf("known_hosts:\n%s", b)
	}
	code, out, _ := run(t, l, "--known-hosts", kh, "good.example.net")
	if code != ExitOK {
		t.Fatalf("compare: %d\n%s", code, out)
	}
	// Same name, different server behind it.
	l.names["good.example.net"] = []netip.Addr{netip.MustParseAddr("192.0.2.4")}
	code, out, _ = run(t, l, "--known-hosts", kh, "good.example.net")
	if code != ExitCritical || !strings.Contains(out, "HOST KEY CHANGED") {
		t.Fatalf("changed: %d\n%s", code, out)
	}
	hashed := filepath.Join(dir, "hashed")
	run(t, l, "--write-known-hosts", hashed, "--hash", "192.0.2.1")
	b, _ = os.ReadFile(hashed)
	if strings.Contains(string(b), "192.0.2.1") || !strings.Contains(string(b), "|1|") {
		t.Fatalf("hashed:\n%s", b)
	}
	if code, out, _ := run(t, l, "--known-hosts", hashed, "192.0.2.1"); code != ExitOK {
		t.Fatalf("hashed compare: %d\n%s", code, out)
	}
	if path, err := exec.LookPath("ssh-keygen"); err == nil {
		if o, err := exec.Command(path, "-F", "192.0.2.1", "-f", hashed).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen -F: %v %s", err, o)
		}
	}
}

func TestBaselineUpdate(t *testing.T) {
	l := newLab(t)
	path := filepath.Join(t.TempDir(), "baseline.json")
	if code, _, errs := run(t, l, "--baseline", path, "--update-baseline", "-v", "192.0.2.1"); code != ExitOK || !strings.Contains(errs, "1 host(s) recorded") {
		t.Fatalf("create: %d %s", code, errs)
	}
	b, err := baseline.Load(path)
	if err != nil || len(b.Hosts["192.0.2.1:22"].Keys) != 2 {
		t.Fatalf("baseline %v %+v", err, b)
	}
	// Point the address at another server: the change is reported and,
	// without --accept-changed, not recorded.
	l.routes["192.0.2.1:22"] = l.routes["192.0.2.4:22"]
	code, out, errs := run(t, l, "--baseline", path, "--update-baseline", "192.0.2.1")
	if code != ExitCritical || !strings.Contains(out, "HOST KEY CHANGED since the baseline") || !strings.Contains(errs, "kept its previous keys") {
		t.Fatalf("changed: %d\n%s\n%s", code, out, errs)
	}
	b, _ = baseline.Load(path)
	if len(b.Hosts["192.0.2.1:22"].Keys) != 2 {
		t.Fatal("changed host overwritten without --accept-changed")
	}
	run(t, l, "--baseline", path, "--update-baseline", "--accept-changed", "192.0.2.1")
	b, _ = baseline.Load(path)
	if len(b.Hosts["192.0.2.1:22"].Keys) != 1 {
		t.Fatalf("--accept-changed: %+v", b.Hosts["192.0.2.1:22"])
	}
	// --quick keeps key types it did not collect.
	l.routes["192.0.2.1:22"] = l.routes["[2001:db8::1]:22"]
	run(t, l, "--baseline", path, "--update-baseline", "--accept-changed", "192.0.2.1")
	run(t, l, "--baseline", path, "--update-baseline", "--quick", "192.0.2.1")
	b, _ = baseline.Load(path)
	if len(b.Hosts["192.0.2.1:22"].Keys) != 2 {
		t.Fatalf("quick update lost keys: %+v", b.Hosts["192.0.2.1:22"])
	}
	if code, _, errs := run(t, l, "--baseline", filepath.Join(t.TempDir(), "missing.json"), "192.0.2.1"); code != ExitUnknown || !strings.Contains(errs, "no such file") {
		t.Fatalf("missing baseline: %d %s", code, errs)
	}
}

func TestTargetsFileAndUsageErrors(t *testing.T) {
	l := newLab(t)
	f := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(f, []byte("# fleet\n192.0.2.1 192.0.2.1:22  # duplicate\n\ngood.example.net\n"), 0o644)
	code, out, _ := run(t, l, "--file", f)
	if code != ExitOK || strings.Count(out, "  OK") != 2 {
		t.Fatalf("file: %d\n%s", code, out)
	}
	for _, args := range [][]string{
		{},
		{"--port", "0", "h"},
		{"--timeout", "0s", "h"},
		{"--concurrency", "0", "h"},
		{"--min-rsa-bits", "512", "h"},
		{"--family", "5", "h"},
		{"--cert-warn", "x", "h"},
		{"--update-baseline", "h"},
		{"--accept-changed", "h"},
		{"--hash", "h"},
		{"--ignore", "nope", "h"},
		{"user@h"},
		{"--known-hosts", "/nonexistent", "h"},
		{"--write-known-hosts", "/nonexistent/dir/kh", "h"},
		{"--file", "/nonexistent"},
		{"--bogus"},
	} {
		if code, _, _ := run(t, l, args...); code != ExitUnknown {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if code, out, _ := run(t, l, "--version"); code != ExitOK || !strings.HasPrefix(out, "ssh-hostkey-audit ") {
		t.Fatal("version")
	}
	if code, _, errs := run(t, l, "--help"); code != ExitOK || !strings.Contains(errs, "Exit codes") || !strings.Contains(errs, "terrapin") {
		t.Fatal("help")
	}
}

func TestInterruptedRunIsUnknown(t *testing.T) {
	l := newLab(t)
	hang := &sshtest.Server{Hang: true}
	l.routes["192.0.2.9:22"] = hang.Start(t)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(150 * time.Millisecond); cancel() }()
	var out, errb bytes.Buffer
	start := time.Now()
	code := Run(ctx, []string{"192.0.2.9", "192.0.2.1"}, &out, &errb, l.deps())
	if code != ExitUnknown || time.Since(start) > 5*time.Second || !strings.Contains(errb.String(), "partial") {
		t.Fatalf("exit %d after %s\n%s\n%s", code, time.Since(start), out.String(), errb.String())
	}
	// --max-time behaves the same way.
	code, _, errs := run(t, l, "--max-time", "200ms", "192.0.2.9")
	if code != ExitUnknown || !strings.Contains(errs, "partial") {
		t.Fatalf("max-time: %d %s", code, errs)
	}
}

func TestParseDays(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 30 * 24 * time.Hour, "72h": 72 * time.Hour, "0d": 0} {
		if got, err := parseDays(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"-1d", "xd", "5", "-3h", "99999d"} {
		if _, err := parseDays(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	_ = sshkey.CertSuffix
}
