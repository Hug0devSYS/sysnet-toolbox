package dane

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/smtptest"
)

func pki(t *testing.T, names ...string) *smtptest.TestPKI {
	t.Helper()
	now := time.Now()
	p, err := smtptest.NewTestPKI(names, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUsable(t *testing.T) {
	h32 := make([]byte, 32)
	for _, c := range []struct {
		t    dnswire.TLSA
		ok   bool
		want string
	}{
		{dnswire.TLSA{Usage: 3, Selector: 1, MatchingType: 1, Data: h32}, true, ""},
		{dnswire.TLSA{Usage: 2, Selector: 0, MatchingType: 2, Data: make([]byte, 64)}, true, ""},
		{dnswire.TLSA{Usage: 3, Selector: 0, MatchingType: 0, Data: []byte{1}}, true, ""},
		{dnswire.TLSA{Usage: 1, Selector: 1, MatchingType: 1, Data: h32}, false, "PKIX-EE"},
		{dnswire.TLSA{Usage: 0, Selector: 1, MatchingType: 1, Data: h32}, false, "PKIX-TA"},
		{dnswire.TLSA{Usage: 4, Selector: 1, MatchingType: 1, Data: h32}, false, "unknown usage"},
		{dnswire.TLSA{Usage: 3, Selector: 2, MatchingType: 1, Data: h32}, false, "unknown selector"},
		{dnswire.TLSA{Usage: 3, Selector: 1, MatchingType: 3, Data: h32}, false, "unknown matching type"},
		{dnswire.TLSA{Usage: 3, Selector: 1, MatchingType: 1, Data: h32[:20]}, false, "20 bytes"},
		{dnswire.TLSA{Usage: 3, Selector: 1, MatchingType: 0}, false, "empty"},
	} {
		ok, why := Usable(&c.t)
		if ok != c.ok || !strings.Contains(why, c.want) {
			t.Errorf("Usable(%s) = %t %q", c.t.String(), ok, why)
		}
	}
}

func TestMatch(t *testing.T) {
	p := pki(t, "mx.example.com")
	other := pki(t, "mx.example.com")
	full := []*x509Cert{p.Leaf, p.CA}
	for _, c := range []struct {
		name string
		t    dnswire.TLSA
		ok   bool
	}{
		{"3 1 1 leaf", dnswire.TLSA{Usage: 3, Selector: 1, MatchingType: 1, Data: Association(p.Leaf, 1, 1)}, true},
		{"3 0 2 leaf", dnswire.TLSA{Usage: 3, Selector: 0, MatchingType: 2, Data: Association(p.Leaf, 0, 2)}, true},
		{"3 0 0 leaf", dnswire.TLSA{Usage: 3, Selector: 0, MatchingType: 0, Data: p.Leaf.Raw}, true},
		{"2 1 1 CA", dnswire.TLSA{Usage: 2, Selector: 1, MatchingType: 1, Data: Association(p.CA, 1, 1)}, true},
		{"3 1 1 CA", dnswire.TLSA{Usage: 3, Selector: 1, MatchingType: 1, Data: Association(p.CA, 1, 1)}, false},
		{"2 1 1 leaf", dnswire.TLSA{Usage: 2, Selector: 1, MatchingType: 1, Data: Association(p.Leaf, 1, 1)}, false},
		{"3 1 1 other key", dnswire.TLSA{Usage: 3, Selector: 1, MatchingType: 1, Data: Association(other.Leaf, 1, 1)}, false},
		{"1 1 1 leaf (PKIX-EE)", dnswire.TLSA{Usage: 1, Selector: 1, MatchingType: 1, Data: Association(p.Leaf, 1, 1)}, false},
	} {
		if got := Match(&c.t, full); got != c.ok {
			t.Errorf("%s: Match = %t", c.name, got)
		}
	}
	// DANE-TA requires the leaf to be signed by the matched CA: a forged
	// chain that merely appends the right CA certificate does not match.
	forged := []*x509Cert{other.Leaf, p.CA}
	ta := dnswire.TLSA{Usage: 2, Selector: 1, MatchingType: 1, Data: Association(p.CA, 1, 1)}
	if Match(&ta, forged) {
		t.Error("DANE-TA matched a leaf not issued by the trust anchor")
	}
	if Match(&ta, nil) {
		t.Error("empty chain matched")
	}
	if hex.EncodeToString(Association(p.Leaf, 5, 1)) != "" {
		t.Error("unknown selector produced data")
	}
}

func prober(srv *smtptest.TestSMTP, roots *smtptest.TestPKI) *Prober {
	return &Prober{Port: srv.Port(), Helo: "probe.example.org", Timeout: 3 * time.Second, Roots: roots.Pool}
}

var lo = []netip.Addr{netip.MustParseAddr("127.0.0.1")}

func TestProbe(t *testing.T) {
	p := pki(t, "mx.example.com")
	srv, err := smtptest.StartTestSMTP(&p.Cert)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	r := prober(srv, p).Probe(context.Background(), "mx.example.com.", lo)
	if r.Error != "" || !r.STARTTLS || !r.PKIXValid || len(r.Chain) != 2 || r.TLSVersion == "" || r.Host != "mx.example.com" {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.Banner, "ESMTP") {
		t.Errorf("banner %q", r.Banner)
	}
	// Name mismatch: PKIX fails, DANE-EE would still match.
	r = prober(srv, p).Probe(context.Background(), "mx2.example.com", lo)
	if r.Error != "" || r.PKIXValid || !strings.Contains(r.PKIXError, "mx2.example.com") {
		t.Fatalf("name mismatch: %+v", r)
	}
	srv.Close()
	cmds := strings.Join(srv.Commands(), ",")
	if strings.Contains(cmds, "MAIL") || !strings.Contains(cmds, "EHLO PROBE.EXAMPLE.ORG,STARTTLS,QUIT") {
		t.Errorf("SMTP dialog = %s", cmds)
	}
}

func TestProbeFailures(t *testing.T) {
	p := pki(t, "mx.example.com")
	srv, _ := smtptest.StartTestSMTP(&p.Cert)
	srv.Set(smtptest.Options{NoSTARTTLS: true})
	r := prober(srv, p).Probe(context.Background(), "mx.example.com", lo)
	if r.Error != "" || r.STARTTLS {
		t.Errorf("no STARTTLS: %+v", r)
	}
	srv.Set(smtptest.Options{Inject: "250 injected\r\n"})
	r = prober(srv, p).Probe(context.Background(), "mx.example.com", lo)
	if !strings.Contains(r.Error, "before the TLS handshake") {
		t.Errorf("injection: %+v", r)
	}
	srv.Set(smtptest.Options{Banner: "554 5.7.1 go away"})
	r = prober(srv, p).Probe(context.Background(), "mx.example.com", lo)
	if !strings.Contains(r.Error, "banner 554") {
		t.Errorf("banner: %+v", r)
	}
	srv.Close()

	// Connection refused on the first address, nothing else to try.
	r = prober(srv, p).Probe(context.Background(), "mx.example.com", lo)
	if r.Error == "" || r.STARTTLS {
		t.Errorf("refused: %+v", r)
	}
	// Silent server: the timeout applies.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(2 * time.Second)
			c.Close()
		}
	}()
	pr := &Prober{Port: ln.Addr().(*net.TCPAddr).Port, Timeout: 200 * time.Millisecond}
	start := time.Now()
	r = pr.Probe(context.Background(), "mx.example.com", lo)
	if r.Error == "" || time.Since(start) > time.Second {
		t.Errorf("silent server: %+v after %s", r, time.Since(start))
	}
	if r := pr.Probe(context.Background(), "mx.example.com", nil); r.Error != "no address" {
		t.Errorf("no address: %+v", r)
	}
}

func TestReadReply(t *testing.T) {
	for _, bad := range []string{"2\r\n", "abc hello\r\n", "250-a\r\n251 b\r\n", "250xhello\r\n", "999 x\r\n"} {
		if _, _, err := readReply(bufioReader(bad)); err == nil {
			t.Errorf("readReply(%q) accepted", bad)
		}
	}
	code, lines, err := readReply(bufioReader("250-mx\r\n250-STARTTLS\r\n250 SIZE 1000\r\n"))
	if err != nil || code != 250 || len(lines) != 3 || lines[1] != "STARTTLS" {
		t.Errorf("%d %q %v", code, lines, err)
	}
}
