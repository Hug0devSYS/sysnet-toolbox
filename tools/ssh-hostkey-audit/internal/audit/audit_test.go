package audit

import (
	"crypto"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/baseline"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/knownhosts"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/scan"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshkey"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshtest"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshwire"
)

var now = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func modern() *sshwire.KexInit {
	return &sshwire.KexInit{
		KexAlgos:                []string{"mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"},
		HostKeyAlgos:            []string{"ssh-ed25519", "rsa-sha2-512"},
		CiphersClientServer:     []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
		CiphersServerClient:     []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
		MACsClientServer:        []string{"hmac-sha2-256-etm@openssh.com"},
		MACsServerClient:        []string{"hmac-sha2-256-etm@openssh.com"},
		CompressionClientServer: []string{"none", "zlib@openssh.com"},
		CompressionServerClient: []string{"none", "zlib@openssh.com"},
	}
}

func key(t *testing.T, s crypto.Signer) *sshkey.PublicKey {
	t.Helper()
	b, err := sshkey.Marshal(s.Public())
	if err != nil {
		t.Fatal(err)
	}
	k, err := sshkey.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func certKey(t *testing.T, host, ca crypto.Signer, o sshtest.CertOptions) *sshkey.PublicKey {
	t.Helper()
	k, err := sshkey.Parse(sshtest.MakeCert(t, host, ca, o))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func result(host string, port int, addr string, ki *sshwire.KexInit, keys ...scan.HostKey) *scan.Result {
	return &scan.Result{
		Target: scan.Target{Host: host, Port: port}, Address: addr,
		Ident: "SSH-2.0-OpenSSH_9.9", Proto: "2.0", Software: "OpenSSH_9.9",
		KexInit: ki, HostKeys: keys, ConnCount: len(keys),
	}
}

func hk(algo string, k *sshkey.PublicKey) scan.HostKey {
	return scan.HostKey{Algorithm: algo, Kex: "curve25519-sha256", Key: k, Verified: true}
}

func analyzeOne(t *testing.T, r *scan.Result, o Options) *Report {
	t.Helper()
	if o.Now.IsZero() {
		o.Now = now
	}
	reps := Analyze([][]*scan.Result{{r}}, o)
	if len(reps) != 1 {
		t.Fatalf("%d reports", len(reps))
	}
	return reps[0]
}

func has(rep *Report, check string, sev finding.Severity, substr string) bool {
	for _, f := range rep.Findings {
		if f.Check == check && f.Severity == sev && strings.Contains(f.Message, substr) {
			return true
		}
	}
	return false
}

func dump(rep *Report) string {
	var sb strings.Builder
	for _, f := range rep.Findings {
		sb.WriteString(f.Severity.String() + " " + f.Check + " " + f.Message + "\n")
	}
	return sb.String()
}

func TestModernServerIsOK(t *testing.T) {
	ed := key(t, sshtest.GenKey(t, "ed25519"))
	rsa := key(t, sshtest.GenKey(t, "rsa3072"))
	rep := analyzeOne(t, result("h", 22, "192.0.2.1:22", modern(), hk("ssh-ed25519", ed), hk("rsa-sha2-512", rsa)), Options{})
	if rep.Status != finding.OK {
		t.Fatalf("status %s\n%s", rep.Status, dump(rep))
	}
	if len(rep.HostKeys) != 2 || rep.HostKeys[1].Bits != 3072 || rep.HostKeys[0].Fingerprint != ed.Fingerprint() || rep.Algorithms == nil {
		t.Fatalf("report %+v", rep.HostKeys)
	}
}

func TestWeakAlgorithms(t *testing.T) {
	ki := &sshwire.KexInit{
		KexAlgos:                []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g==", "foo-kex@example.com"},
		HostKeyAlgos:            []string{"ssh-rsa", "ssh-dss"},
		CiphersClientServer:     []string{"aes128-ctr", "3des-cbc"},
		CiphersServerClient:     []string{"aes128-ctr", "arcfour", "aes256-cbc"},
		MACsClientServer:        []string{"hmac-md5", "hmac-sha2-256"},
		MACsServerClient:        []string{"hmac-sha1"},
		CompressionClientServer: []string{"none", "zlib"},
		CompressionServerClient: []string{"none"},
	}
	rep := analyzeOne(t, result("h", 22, "192.0.2.1:22", ki), Options{RequirePQ: true})
	for _, c := range []struct {
		check string
		sev   finding.Severity
		sub   string
	}{
		{"kex", finding.Critical, "diffie-hellman-group1-sha1"},
		{"kex", finding.Warning, "diffie-hellman-group14-sha1"},
		{"kex", finding.Warning, "gss-gex-sha1"},
		{"kex", finding.Info, "unrecognised key exchange \"foo-kex@example.com\""},
		{"hostkey-alg", finding.Critical, "ssh-dss"},
		{"hostkey-alg", finding.Warning, "ssh-rsa"},
		{"cipher", finding.Critical, "3des-cbc"},
		{"cipher", finding.Critical, "arcfour"},
		{"cipher", finding.Warning, "aes256-cbc"},
		{"mac", finding.Critical, "hmac-md5"},
		{"mac", finding.Warning, "hmac-sha1"},
		{"mac", finding.Info, "hmac-sha2-256"},
		{"compression", finding.Warning, "zlib"},
		{"post-quantum", finding.Warning, "no post-quantum"},
	} {
		if !has(rep, c.check, c.sev, c.sub) {
			t.Errorf("missing %s %s %q\n%s", c.sev, c.check, c.sub, dump(rep))
		}
	}
	if rep.Status != finding.Critical {
		t.Fatalf("status %s", rep.Status)
	}
	// --allow and --ignore.
	rep = analyzeOne(t, result("h", 22, "192.0.2.1:22", ki), Options{
		Allow:  map[string]bool{"3des-cbc": true, "arcfour": true, "hmac-md5": true, "ssh-dss": true, "diffie-hellman-group1-sha1": true},
		Ignore: map[string]bool{"post-quantum": true},
	})
	if rep.Status != finding.Warning || has(rep, "post-quantum", finding.Info, "") {
		t.Fatalf("allow/ignore: %s\n%s", rep.Status, dump(rep))
	}
}

func TestTerrapin(t *testing.T) {
	cases := []struct {
		kex, ciphers, macs []string
		exposed            bool
	}{
		{[]string{"curve25519-sha256"}, []string{"chacha20-poly1305@openssh.com"}, []string{"hmac-sha2-256"}, true},
		{[]string{"curve25519-sha256", "kex-strict-s-v00@openssh.com"}, []string{"chacha20-poly1305@openssh.com"}, nil, false},
		{[]string{"curve25519-sha256"}, []string{"aes128-cbc", "aes128-ctr"}, []string{"hmac-sha2-256-etm@openssh.com"}, true},
		{[]string{"curve25519-sha256"}, []string{"aes128-cbc"}, []string{"hmac-sha2-256"}, false},
		{[]string{"curve25519-sha256"}, []string{"aes128-gcm@openssh.com"}, []string{"hmac-sha2-256-etm@openssh.com"}, false},
	}
	for i, c := range cases {
		if got, _ := terrapinExposed(c.kex, c.ciphers, c.macs); got != c.exposed {
			t.Errorf("case %d: exposed=%v", i, got)
		}
	}
	ki := modern()
	ki.KexAlgos = []string{"curve25519-sha256"}
	rep := analyzeOne(t, result("h", 22, "a:22", ki), Options{})
	if !has(rep, "terrapin", finding.Warning, "CVE-2023-48795") || !has(rep, "post-quantum", finding.Info, "") {
		t.Fatal(dump(rep))
	}
}

func TestKeyStrengthAndSignature(t *testing.T) {
	r1024 := key(t, sshtest.GenKey(t, "rsa1024"))
	r2048 := key(t, sshtest.GenKey(t, "rsa2048"))
	ed := key(t, sshtest.GenKey(t, "ed25519"))
	bad := hk("ssh-ed25519", ed)
	bad.Verified, bad.Error = false, "exchange hash signature: invalid ed25519 signature"
	rep := analyzeOne(t, result("h", 22, "a:22", modern(), hk("rsa-sha2-512", r1024), bad), Options{})
	if !has(rep, "key", finding.Critical, "RSA host key of 1024 bits") || !has(rep, "signature", finding.Critical, "does not verify") {
		t.Fatal(dump(rep))
	}
	rep = analyzeOne(t, result("h", 22, "a:22", modern(), hk("rsa-sha2-512", r2048)), Options{})
	if !has(rep, "key", finding.Warning, "2048 bits (< 3072") || rep.Status != finding.Warning {
		t.Fatal(dump(rep))
	}
	rep = analyzeOne(t, result("h", 22, "a:22", modern(), hk("rsa-sha2-512", r2048)), Options{MinRSABits: 2048})
	if rep.Status != finding.OK {
		t.Fatal(dump(rep))
	}
	failed := scan.HostKey{Algorithm: "ecdsa-sha2-nistp256", Error: "read key exchange reply: timeout"}
	rep = analyzeOne(t, result("h", 22, "a:22", modern(), hk("ssh-ed25519", ed), failed), Options{})
	if !has(rep, "scan", finding.Unknown, "could not collect the ecdsa-sha2-nistp256 host key") || rep.Status != finding.Unknown {
		t.Fatal(dump(rep))
	}
}

func TestCertificateChecks(t *testing.T) {
	host := sshtest.GenKey(t, "ed25519")
	ca := sshtest.GenKey(t, "ed25519#ca")
	day := uint64(24 * 3600)
	n := uint64(now.Unix())
	cases := []struct {
		name string
		o    sshtest.CertOptions
		ca   crypto.Signer
		sev  finding.Severity
		sub  string
	}{
		{"valid", sshtest.CertOptions{Principals: []string{"web01.example.net"}, ValidAfter: n - day, ValidBefore: n + 90*day}, ca, finding.OK, ""},
		{"wildcard principal", sshtest.CertOptions{Principals: []string{"*.example.net"}}, ca, finding.OK, ""},
		{"expired", sshtest.CertOptions{Principals: []string{"web01.example.net"}, ValidBefore: n - day}, ca, finding.Critical, "certificate expired"},
		{"not yet valid", sshtest.CertOptions{Principals: []string{"web01.example.net"}, ValidAfter: n + day}, ca, finding.Critical, "not valid before"},
		{"expiring", sshtest.CertOptions{Principals: []string{"web01.example.net"}, ValidBefore: n + 3*day}, ca, finding.Warning, "expires on"},
		{"no principals", sshtest.CertOptions{}, ca, finding.Warning, "without principals"},
		{"wrong principal", sshtest.CertOptions{Principals: []string{"db01"}}, ca, finding.Warning, "not among the certificate principals"},
		{"user cert", sshtest.CertOptions{Type: sshkey.CertTypeUser, Principals: []string{"web01.example.net"}}, ca, finding.Critical, "user certificate"},
		{"bad CA signature", sshtest.CertOptions{Principals: []string{"web01.example.net"}, Corrupt: true}, ca, finding.Critical, "does not verify"},
		{"ssh-rsa CA signature", sshtest.CertOptions{Principals: []string{"web01.example.net"}, SigAlgo: "ssh-rsa"}, sshtest.GenKey(t, "rsa3072#ca"), finding.Warning, "ssh-rsa (SHA-1)"},
		{"weak CA", sshtest.CertOptions{Principals: []string{"web01.example.net"}}, sshtest.GenKey(t, "rsa1024#ca"), finding.Critical, "RSA CA key of 1024 bits"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ck := certKey(t, host, c.ca, c.o)
			rep := analyzeOne(t, result("web01.example.net", 22, "192.0.2.1:22", modern(), hk("ssh-ed25519-cert-v01@openssh.com", ck)), Options{CertWarn: 30 * 24 * time.Hour})
			if c.sev == finding.OK {
				if rep.Status != finding.OK {
					t.Fatal(dump(rep))
				}
				return
			}
			if !has(rep, "certificate", c.sev, c.sub) {
				t.Fatal(dump(rep))
			}
		})
	}
	ck := certKey(t, host, ca, sshtest.CertOptions{KeyID: "id", Serial: 3, Principals: []string{"a"}, ValidAfter: 1, ValidBefore: n})
	rep := analyzeOne(t, result("a", 22, "x:22", modern(), hk("ssh-ed25519-cert-v01@openssh.com", ck)), Options{})
	c := rep.HostKeys[0].Certificate
	if c == nil || c.Type != "host" || c.KeyID != "id" || c.Serial != 3 || c.ValidBefore != now.Format(time.RFC3339) || c.CAType != "ssh-ed25519" {
		t.Fatalf("cert report %+v", c)
	}
}

func khDB(t *testing.T, lines ...string) *knownhosts.DB {
	t.Helper()
	db := &knownhosts.DB{}
	if err := db.Read(strings.NewReader(strings.Join(lines, "\n")), "kh"); err != nil {
		t.Fatal(err)
	}
	if len(db.Warnings) > 0 {
		t.Fatal(db.Warnings)
	}
	return db
}

func TestKnownHosts(t *testing.T) {
	ed := key(t, sshtest.GenKey(t, "ed25519"))
	ed2 := key(t, sshtest.GenKey(t, "ed25519#2"))
	rsa := key(t, sshtest.GenKey(t, "rsa3072"))
	p256 := key(t, sshtest.GenKey(t, "p256"))
	r := func() *scan.Result {
		return result("web01", 2222, "192.0.2.1:2222", modern(), hk("ssh-ed25519", ed), hk("rsa-sha2-512", rsa))
	}
	run := func(db *knownhosts.DB) *Report { return analyzeOne(t, r(), Options{KnownHosts: db}) }

	rep := run(khDB(t, "[web01]:2222 "+ed.AuthorizedLine(), "[web01]:2222 "+rsa.AuthorizedLine()))
	if rep.Status != finding.OK {
		t.Fatal("exact match: " + dump(rep))
	}
	// Recorded under the address only.
	rep = run(khDB(t, "[192.0.2.1]:2222 "+ed.AuthorizedLine()))
	if !has(rep, "known-hosts", finding.Info, "ssh-rsa key not recorded") || rep.Status != finding.OK {
		t.Fatal("by address: " + dump(rep))
	}
	rep = run(khDB(t, "[web01]:2222 "+ed2.AuthorizedLine()))
	if !has(rep, "known-hosts", finding.Critical, "HOST KEY CHANGED") || !has(rep, "known-hosts", finding.Critical, "kh:1") {
		t.Fatal("changed: " + dump(rep))
	}
	rep = run(khDB(t, "web01 "+ed.AuthorizedLine())) // port 22 entry
	if !has(rep, "known-hosts", finding.Warning, "not in known_hosts") {
		t.Fatal("wrong port: " + dump(rep))
	}
	rep = run(khDB(t, "[web01]:2222 "+ed.AuthorizedLine(), "@revoked * "+rsa.AuthorizedLine()))
	if !has(rep, "known-hosts", finding.Critical, "@revoked") {
		t.Fatal("revoked: " + dump(rep))
	}
	rep = run(khDB(t, "[web01]:2222 "+ed.AuthorizedLine(), "[web01]:2222 "+rsa.AuthorizedLine(), "[web01]:2222 "+p256.AuthorizedLine()))
	if !has(rep, "known-hosts", finding.Info, "stale known_hosts entry at kh:3") {
		t.Fatal("stale: " + dump(rep))
	}
	rep = analyzeOne(t, r(), Options{KnownHosts: khDB(t, "[web01]:2222 "+ed.AuthorizedLine(), "[web01]:2222 "+p256.AuthorizedLine()), Quick: true})
	if has(rep, "known-hosts", finding.Info, "stale") {
		t.Fatal("stale reported in quick mode")
	}

	// Certificates and @cert-authority.
	ca := sshtest.GenKey(t, "ed25519#ca")
	caKey := key(t, ca)
	ck := certKey(t, sshtest.GenKey(t, "ed25519"), ca, sshtest.CertOptions{Principals: []string{"web01"}})
	rc := result("web01", 22, "192.0.2.1:22", modern(), hk("ssh-ed25519-cert-v01@openssh.com", ck))
	rep = analyzeOne(t, rc, Options{KnownHosts: khDB(t, "@cert-authority * "+caKey.AuthorizedLine())})
	if rep.Status != finding.OK {
		t.Fatal("trusted CA: " + dump(rep))
	}
	rep = analyzeOne(t, rc, Options{KnownHosts: khDB(t, "@cert-authority * "+key(t, sshtest.GenKey(t, "ed25519#otherca")).AuthorizedLine(), "web01 "+ed.AuthorizedLine())})
	if !has(rep, "known-hosts", finding.Warning, "not a @cert-authority") || rep.Status != finding.Warning {
		t.Fatal("untrusted CA falls back to the plain key: " + dump(rep))
	}
	rep = analyzeOne(t, rc, Options{KnownHosts: khDB(t, "@cert-authority * "+caKey.AuthorizedLine(), "@revoked * "+caKey.AuthorizedLine())})
	if !has(rep, "known-hosts", finding.Critical, "CA key is marked @revoked") {
		t.Fatal("revoked CA: " + dump(rep))
	}
}

func TestBaseline(t *testing.T) {
	ed := key(t, sshtest.GenKey(t, "ed25519"))
	ed2 := key(t, sshtest.GenKey(t, "ed25519#2"))
	rsa := key(t, sshtest.GenKey(t, "rsa3072"))
	b := baseline.New()
	rep := analyzeOne(t, result("h", 22, "a:22", modern(), hk("ssh-ed25519", ed)), Options{Baseline: b})
	if !has(rep, "baseline", finding.Info, "not in the baseline") {
		t.Fatal(dump(rep))
	}
	b.Set("h:22", BaselineKeys(rep), now)
	rep = analyzeOne(t, result("h", 22, "a:22", modern(), hk("ssh-ed25519", ed), hk("rsa-sha2-512", rsa)), Options{Baseline: b})
	if !has(rep, "baseline", finding.Info, "new ssh-rsa key") || rep.Status != finding.OK {
		t.Fatal(dump(rep))
	}
	rep = analyzeOne(t, result("h", 22, "a:22", modern(), hk("ssh-ed25519", ed2)), Options{Baseline: b})
	if !has(rep, "baseline", finding.Critical, "HOST KEY CHANGED since the baseline (2026-12-09)") {
		t.Fatal(dump(rep))
	}
	rep = analyzeOne(t, result("h", 22, "a:22", modern(), hk("rsa-sha2-512", rsa)), Options{Baseline: b})
	if !has(rep, "baseline", finding.Warning, "no longer offered") {
		t.Fatal(dump(rep))
	}
	// Unverified keys are never recorded.
	unv := hk("ssh-ed25519", ed2)
	unv.Verified = false
	if got := BaselineKeys(analyzeOne(t, result("h", 22, "a:22", modern(), unv), Options{})); len(got) != 0 {
		t.Fatalf("unverified key recorded: %v", got)
	}
	if k := BaselineKeys(rep); len(k) != 1 || k[0].Key != base64.StdEncoding.EncodeToString(rsa.Blob) {
		t.Fatalf("baseline keys %v", k)
	}
}

func TestSharedKeysAndAddressDrift(t *testing.T) {
	ed := key(t, sshtest.GenKey(t, "ed25519"))
	ed2 := key(t, sshtest.GenKey(t, "ed25519#2"))
	results := [][]*scan.Result{
		{result("web01", 22, "192.0.2.1:22", modern(), hk("ssh-ed25519", ed))},
		{result("web02", 22, "192.0.2.2:22", modern(), hk("ssh-ed25519", ed))},
		{result("web01-alias", 22, "192.0.2.1:22", modern(), hk("ssh-ed25519", ed))}, // same address: not "shared"
		{result("web03", 22, "192.0.2.3:22", modern(), hk("ssh-ed25519", ed2))},
	}
	reps := Analyze(results, Options{Now: now})
	if !has(reps[0], "shared-key", finding.Warning, "web02:22") || has(reps[0], "shared-key", finding.Warning, "web01-alias") {
		t.Fatal(dump(reps[0]))
	}
	if !has(reps[1], "shared-key", finding.Warning, "web01:22, web01-alias:22") || reps[3].Status != finding.OK {
		t.Fatal(dump(reps[1]) + dump(reps[3]))
	}

	ki2 := modern()
	ki2.CiphersClientServer = append(ki2.CiphersClientServer, "aes128-ctr")
	multi := [][]*scan.Result{{
		result("lb", 22, "192.0.2.1:22", modern(), hk("ssh-ed25519", ed)),
		result("lb", 22, "192.0.2.2:22", ki2, hk("ssh-ed25519", ed2)),
		{Target: scan.Target{Host: "lb", Port: 22}, Address: "192.0.2.3:22", Err: "connect: timeout"},
	}}
	rep := Analyze(multi, Options{Now: now})[0]
	if !has(rep, "address-drift", finding.Warning, "different ssh-ed25519 keys") ||
		!has(rep, "address-drift", finding.Warning, "advertises different ciphers") ||
		!has(rep, "scan", finding.Unknown, "connect: timeout") || len(rep.Addresses) != 3 {
		t.Fatal(dump(rep))
	}
	if rep.Status != finding.Unknown {
		t.Fatalf("status %s", rep.Status)
	}
}

func TestUnreachable(t *testing.T) {
	rep := Analyze([][]*scan.Result{{{Target: scan.Target{Host: "h", Port: 22}, Address: "a:22", Err: "connect: connection refused"}}}, Options{Now: now})[0]
	if rep.Status != finding.Unknown || rep.Algorithms != nil || len(rep.HostKeys) != 0 {
		t.Fatalf("%+v", rep)
	}
	r := result("h", 22, "a:22", modern())
	r.Proto, r.Preamble = "1.99", []string{"banner"}
	rep = analyzeOne(t, r, Options{})
	if !has(rep, "protocol", finding.Warning, "1.99") || !has(rep, "protocol", finding.Info, "1 line(s)") {
		t.Fatal(dump(rep))
	}
}
