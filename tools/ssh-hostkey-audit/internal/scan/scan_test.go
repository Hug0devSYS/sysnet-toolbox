package scan_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/scan"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshkey"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshtest"
)

func fullServer(t *testing.T) *sshtest.Server {
	ed := sshtest.NewKey(t, sshtest.GenKey(t, "ed25519"))
	rsa := sshtest.NewKey(t, sshtest.GenKey(t, "rsa3072"))
	ec := sshtest.NewKey(t, sshtest.GenKey(t, "p384"))
	cert := &sshtest.Key{Signer: sshtest.GenKey(t, "ed25519"), Blob: sshtest.MakeCert(t, sshtest.GenKey(t, "ed25519"), sshtest.GenKey(t, "ed25519#ca"), sshtest.CertOptions{KeyID: "h", Principals: []string{"127.0.0.1"}})}
	return &sshtest.Server{HostKeys: map[string]*sshtest.Key{
		"ssh-ed25519": ed, "rsa-sha2-512": rsa, "rsa-sha2-256": rsa, "ssh-rsa": rsa,
		"ecdsa-sha2-nistp384": ec, "ssh-ed25519-cert-v01@openssh.com": cert,
		"x509v3-ssh-rsa": rsa, // not supported by the scanner: skipped
	}}
}

func run(t *testing.T, s *sshtest.Server, o scan.Options) *scan.Result {
	t.Helper()
	addr := s.Start(t)
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Second
	}
	return scan.Scan(context.Background(), scan.Target{Host: "127.0.0.1", Port: 22}, addr, o)
}

func TestCollectsEveryKeyFamily(t *testing.T) {
	s := fullServer(t)
	s.Preamble = []string{"Authorized use only"}
	s.IgnoreBefore = 2
	r := run(t, s, scan.Options{})
	if r.Err != "" {
		t.Fatal(r.Err)
	}
	if r.Software != "OpenSSH_9.9" || r.Comments != "test" || len(r.Preamble) != 1 {
		t.Fatalf("ident %q %q %v", r.Software, r.Comments, r.Preamble)
	}
	got := map[string]bool{}
	for _, k := range r.HostKeys {
		if !k.Verified || k.Error != "" {
			t.Errorf("%s: verified=%v err=%s", k.Algorithm, k.Verified, k.Error)
		}
		got[k.Algorithm] = true
	}
	// One connection per family, best algorithm of each: RSA via
	// rsa-sha2-512 only.
	for _, a := range []string{"ssh-ed25519", "rsa-sha2-512", "ecdsa-sha2-nistp384", "ssh-ed25519-cert-v01@openssh.com"} {
		if !got[a] {
			t.Errorf("missing %s (got %v)", a, got)
		}
	}
	if len(r.HostKeys) != 4 || r.ConnCount != 4 || int(s.Conns.Load()) != 4 {
		t.Fatalf("keys %d, connections %d/%d", len(r.HostKeys), r.ConnCount, s.Conns.Load())
	}
	if len(r.Skipped) != 1 || r.Skipped[0] != "x509v3-ssh-rsa" {
		t.Fatalf("skipped %v", r.Skipped)
	}
	if r.HostKeys[0].Algorithm != "ssh-ed25519" {
		t.Fatalf("first key %s, want the preferred ssh-ed25519", r.HostKeys[0].Algorithm)
	}
}

func TestQuickModeOneConnection(t *testing.T) {
	s := fullServer(t)
	r := run(t, s, scan.Options{Quick: true})
	if len(r.HostKeys) != 1 || s.Conns.Load() != 1 || r.KexInit == nil {
		t.Fatalf("keys %d conns %d", len(r.HostKeys), s.Conns.Load())
	}
}

func TestEveryKexMethodAgainstServer(t *testing.T) {
	for _, k := range []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "ecdh-sha2-nistp521", "curve25519-sha256@libssh.org"} {
		s := &sshtest.Server{Kex: []string{"sntrup761x25519-sha512", k}, HostKeys: map[string]*sshtest.Key{"ssh-ed25519": sshtest.NewKey(t, sshtest.GenKey(t, "ed25519"))}}
		r := run(t, s, scan.Options{})
		if len(r.HostKeys) != 1 || !r.HostKeys[0].Verified || r.HostKeys[0].Kex != k {
			t.Errorf("%s: %+v %s", k, r.HostKeys, r.Err)
		}
	}
}

func TestBadSignature(t *testing.T) {
	s := &sshtest.Server{BadSignature: true, HostKeys: map[string]*sshtest.Key{"ecdsa-sha2-nistp256": sshtest.NewKey(t, sshtest.GenKey(t, "p256"))}}
	r := run(t, s, scan.Options{})
	if len(r.HostKeys) != 1 || r.HostKeys[0].Verified || !strings.Contains(r.HostKeys[0].Error, "signature") || r.HostKeys[0].Key == nil {
		t.Fatalf("%+v", r.HostKeys)
	}
}

func TestWrongKeyForAlgorithm(t *testing.T) {
	ed := sshtest.NewKey(t, sshtest.GenKey(t, "ed25519"))
	other, _ := sshkey.Marshal(sshtest.GenKey(t, "p256").Public())
	s := &sshtest.Server{WrongKeyBlob: other, HostKeys: map[string]*sshtest.Key{"ssh-ed25519": ed}}
	r := run(t, s, scan.Options{})
	if len(r.HostKeys) != 1 || r.HostKeys[0].Verified || !strings.Contains(r.HostKeys[0].Error, "sent a ecdsa-sha2-nistp256 key") {
		t.Fatalf("%+v", r.HostKeys)
	}
	s = &sshtest.Server{WrongKeyBlob: []byte("garbage"), HostKeys: map[string]*sshtest.Key{"ssh-ed25519": ed}}
	r = run(t, s, scan.Options{})
	if r.HostKeys[0].Key != nil || !strings.Contains(r.HostKeys[0].Error, "cannot decode") {
		t.Fatalf("%+v", r.HostKeys)
	}
}

func TestFailures(t *testing.T) {
	ed := map[string]*sshtest.Key{"ssh-ed25519": sshtest.NewKey(t, sshtest.GenKey(t, "ed25519"))}
	cases := []struct {
		name    string
		s       *sshtest.Server
		want    string
		kexinit bool
	}{
		{"disconnect", &sshtest.Server{DisconnectMsg: "go away", HostKeys: ed}, "disconnect code 11: go away", true},
		{"close after ident", &sshtest.Server{CloseAfterID: true, HostKeys: ed}, "by the server", false},
		{"http", &sshtest.Server{Garbage: "HTTP/1.1 400 Bad Request\r\n\r\n", HostKeys: ed}, "read identification", false},
		{"ssh1", &sshtest.Server{Ident: "SSH-1.5-old", HostKeys: ed}, "SSH protocol 1.5 only", false},
		{"no common kex", &sshtest.Server{Kex: []string{"sntrup761x25519-sha512"}, HostKeys: ed}, "no key exchange method in common", true},
		{"no supported host key", &sshtest.Server{HostKeys: map[string]*sshtest.Key{"x509v3-sign-rsa": ed["ssh-ed25519"]}}, "no supported host key algorithm", true},
		{"hang", &sshtest.Server{Hang: true, HostKeys: ed}, "timeout", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := run(t, c.s, scan.Options{Timeout: 500 * time.Millisecond})
			if !strings.Contains(r.Err, c.want) || (r.KexInit != nil) != c.kexinit {
				t.Fatalf("err %q kexinit %v", r.Err, r.KexInit != nil)
			}
		})
	}
}

func TestConnectionRefusedAndCancel(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	r := scan.Scan(context.Background(), scan.Target{Host: "127.0.0.1", Port: 1}, addr, scan.Options{Timeout: time.Second})
	if !strings.Contains(r.Err, "connect") {
		t.Fatalf("refused: %q", r.Err)
	}
	s := &sshtest.Server{Hang: true}
	addr = s.Start(t)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	start := time.Now()
	r = scan.Scan(ctx, scan.Target{Host: "127.0.0.1", Port: 1}, addr, scan.Options{Timeout: 10 * time.Second})
	if time.Since(start) > 3*time.Second || !strings.Contains(r.Err, "interrupted") {
		t.Fatalf("cancel: %q after %s", r.Err, time.Since(start))
	}
}

func TestParseTarget(t *testing.T) {
	good := map[string]string{
		"host":               "host:22",
		"Host.Example.NET.":  "host.example.net:22",
		"host:2222":          "host:2222",
		"192.0.2.1":          "192.0.2.1:22",
		"192.0.2.1:830":      "192.0.2.1:830",
		"2001:db8::1":        "[2001:db8::1]:22",
		"[2001:db8::1]:2222": "[2001:db8::1]:2222",
		"[2001:DB8::1]":      "",
	}
	for in, want := range good {
		got, err := scan.ParseTarget(in, 22)
		if want == "" {
			if err == nil {
				t.Errorf("%q accepted as %s", in, got)
			}
			continue
		}
		if err != nil || got.String() != want {
			t.Errorf("%q -> %v %v, want %s", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "user@host", "host:0", "host:70000", "host:x", "-bad.example", "a b", "http://x", "[::1", "h..x"} {
		if got, err := scan.ParseTarget(bad, 22); err == nil {
			t.Errorf("%q accepted as %v", bad, got)
		}
	}
}
