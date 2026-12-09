package sshkey_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshkey"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshtest"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshwire"
)

// Vectors produced with OpenSSH 9.6 ssh-keygen -l / -E md5 -l.
const (
	ed25519Line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBM96m3LbMuYyxEWxojHC+oClxxAjsJaBrxxsnccNDfo"
	ed25519FP   = "SHA256:lR7ejghK8FY7SLMH0SDNnHYrndzCzJkxpJfLgdCwBX0"
	ed25519MD5  = "MD5:ea:2d:10:06:8d:0e:01:3f:37:d0:11:fb:09:45:cd:f6"
	rsaLine     = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDq7JW+oVRj+DMuQoZJbIvdBPjAYqLxb3JrHsNnlOLxCHYNPtct38iCc5WxbyhEp1EF84Jc5FQZPYu/fwpFiyp8gbXkZcu4rDAa2+pu/gssQS1CU0KjSNb8uqaINk52tz1PQh30jOjPUq/A/WdnBgX4IV9rouACCI498SeTW59pBqH/0fqdydo+jV4kXfEoDnSpRK8frkgiOjfzPcrr0WwsU0Jq4JE1ps2wDn2Qon3R/vLbhhofz1ocgjOpqgmx0Gc7nnd3rFok5Eqvbku/ZnimTc+Zawhh/de5O1wgbDiFXQyM4aR87Dl2HNwEWtGUd8YfwXFrIf0O7XjvUI508L+p"
	rsaFP       = "SHA256:XsF2iPrVcDDhDIZY9iIuRT63t97G80iGiun10HcHdZw"
)

func parseLine(t *testing.T, line string) *sshkey.PublicKey {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(strings.Fields(line)[1])
	if err != nil {
		t.Fatal(err)
	}
	k, err := sshkey.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestOpenSSHVectors(t *testing.T) {
	k := parseLine(t, ed25519Line)
	if k.Type != sshkey.TypeED25519 || k.Bits != 256 || k.Fingerprint() != ed25519FP || sshkey.FingerprintMD5(k.Blob) != ed25519MD5 {
		t.Fatalf("ed25519: %s %d %s", k.Type, k.Bits, k.Fingerprint())
	}
	if k.AuthorizedLine() != ed25519Line {
		t.Fatalf("authorized line %q", k.AuthorizedLine())
	}
	r := parseLine(t, rsaLine)
	if r.Type != sshkey.TypeRSA || r.Bits != 2048 || r.Fingerprint() != rsaFP {
		t.Fatalf("rsa: %s %d %s", r.Type, r.Bits, r.Fingerprint())
	}
}

func TestMarshalParseVerifyAllTypes(t *testing.T) {
	data := []byte("exchange hash")
	for _, c := range []struct {
		kind, algo string
		bits       int
	}{
		{"ed25519", "ssh-ed25519", 256},
		{"rsa2048", "rsa-sha2-512", 2048},
		{"rsa2048", "rsa-sha2-256", 2048},
		{"rsa2048", "ssh-rsa", 2048},
		{"p256", "ecdsa-sha2-nistp256", 256},
		{"p384", "ecdsa-sha2-nistp384", 384},
		{"p521", "ecdsa-sha2-nistp521", 521},
	} {
		s := sshtest.GenKey(t, c.kind)
		blob, err := sshkey.Marshal(s.Public())
		if err != nil {
			t.Fatal(err)
		}
		k, err := sshkey.Parse(blob)
		if err != nil {
			t.Fatalf("%s: %v", c.algo, err)
		}
		if k.Bits != c.bits {
			t.Errorf("%s: bits %d", c.algo, k.Bits)
		}
		sig := sshtest.Sign(t, s, c.algo, data)
		if err := sshkey.Verify(k, c.algo, data, sig); err != nil {
			t.Errorf("%s: %v", c.algo, err)
		}
		if err := sshkey.Verify(k, c.algo, []byte("other"), sig); err == nil {
			t.Errorf("%s: signature over other data accepted", c.algo)
		}
		if c.algo != "ssh-ed25519" {
			if err := sshkey.Verify(k, "ssh-ed25519", data, sig); err == nil {
				t.Errorf("%s: wrong expected algorithm accepted", c.algo)
			}
		}
	}
	// A signature of one key type presented for another key.
	ed := sshtest.GenKey(t, "ed25519")
	rsaBlob, _ := sshkey.Marshal(sshtest.GenKey(t, "rsa2048").Public())
	rk, _ := sshkey.Parse(rsaBlob)
	if err := sshkey.Verify(rk, "", data, sshtest.Sign(t, ed, "ssh-ed25519", data)); err == nil {
		t.Fatal("ed25519 signature accepted for an RSA key")
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	good, _ := sshkey.Marshal(sshtest.GenKey(t, "ed25519").Public())
	cases := map[string][]byte{
		"trailing":    append(append([]byte(nil), good...), 0),
		"truncated":   good[:len(good)-3],
		"unknown":     (&sshwire.Writer{}).Str("ssh-foo").Str("x").Bytes(),
		"short ed":    (&sshwire.Writer{}).Str("ssh-ed25519").String(make([]byte, 31)).Bytes(),
		"rsa zero e":  (&sshwire.Writer{}).Str("ssh-rsa").MPInt(big.NewInt(0)).MPInt(big.NewInt(12345)).Bytes(),
		"rsa huge":    (&sshwire.Writer{}).Str("ssh-rsa").MPInt(big.NewInt(65537)).MPInt(new(big.Int).Lsh(big.NewInt(1), 20000)).Bytes(),
		"ecdsa curve": (&sshwire.Writer{}).Str("ecdsa-sha2-nistp256").Str("nistp384").String([]byte{4, 1, 2}).Bytes(),
		"ecdsa point": (&sshwire.Writer{}).Str("ecdsa-sha2-nistp256").Str("nistp256").String(append([]byte{4}, make([]byte, 64)...)).Bytes(),
		"empty":       {},
	}
	for name, b := range cases {
		if _, err := sshkey.Parse(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCertificate(t *testing.T) {
	host := sshtest.GenKey(t, "p256")
	ca := sshtest.GenKey(t, "ed25519#ca")
	blob := sshtest.MakeCert(t, host, ca, sshtest.CertOptions{KeyID: "web01", Serial: 42, Principals: []string{"web01", "*.example.net"}, ValidAfter: 1000, ValidBefore: 2000})
	k, err := sshkey.Parse(blob)
	if err != nil {
		t.Fatal(err)
	}
	c := k.Cert
	if k.Type != "ecdsa-sha2-nistp256-cert-v01@openssh.com" || k.PlainType() != "ecdsa-sha2-nistp256" || c == nil {
		t.Fatalf("type %s", k.Type)
	}
	plain, _ := sshkey.Marshal(host.Public())
	if string(k.PlainBlob()) != string(plain) || k.Fingerprint() != sshkey.FingerprintSHA256(plain) {
		t.Fatal("plain key of the certificate differs from the certified key")
	}
	if !c.SignatureValid || c.KeyID != "web01" || c.Serial != 42 || c.Type != sshkey.CertTypeHost ||
		len(c.Principals) != 2 || c.ValidAfterTime().Unix() != 1000 || c.ValidBeforeTime().Unix() != 2000 || c.Forever() {
		t.Fatalf("cert fields %+v", c)
	}
	caBlob, _ := sshkey.Marshal(ca.Public())
	if c.SignatureKey.Fingerprint() != sshkey.FingerprintSHA256(caBlob) {
		t.Fatal("CA fingerprint")
	}
	// The exchange-hash signature of a certificate host key is made by
	// the certified key.
	sig := sshtest.Sign(t, host, "ecdsa-sha2-nistp256", []byte("h"))
	if err := sshkey.Verify(k, "ecdsa-sha2-nistp256", []byte("h"), sig); err != nil {
		t.Fatal(err)
	}

	bad := sshtest.MakeCert(t, host, ca, sshtest.CertOptions{Corrupt: true})
	k, err = sshkey.Parse(bad)
	if err != nil || k.Cert.SignatureValid || k.Cert.SignatureError == "" || !k.Cert.Forever() {
		t.Fatalf("corrupt CA signature: %v %+v", err, k.Cert)
	}
	rsaCA := sshtest.GenKey(t, "rsa2048#ca")
	k, err = sshkey.Parse(sshtest.MakeCert(t, host, rsaCA, sshtest.CertOptions{SigAlgo: "ssh-rsa"}))
	if err != nil || !k.Cert.SignatureValid || k.Cert.SignatureAlgo != "ssh-rsa" {
		t.Fatalf("ssh-rsa CA signature: %v", err)
	}
	if _, err := sshkey.Parse(blob[:len(blob)-1]); err == nil {
		t.Fatal("truncated certificate accepted")
	}
}

func TestHostKeyAlgoMapping(t *testing.T) {
	for algo, want := range map[string]string{
		"rsa-sha2-512":                      "ssh-rsa",
		"ssh-rsa":                           "ssh-rsa",
		"ssh-ed25519":                       "ssh-ed25519",
		"rsa-sha2-256-cert-v01@openssh.com": "ssh-rsa-cert-v01@openssh.com",
		"ssh-ed25519-cert-v01@openssh.com":  "ssh-ed25519-cert-v01@openssh.com",
	} {
		if got, _ := sshkey.KeyTypeForHostKeyAlgo(algo); got != want {
			t.Errorf("%s -> %s, want %s", algo, got, want)
		}
	}
	if got := sshkey.SigAlgoForHostKeyAlgo("rsa-sha2-256-cert-v01@openssh.com"); got != "rsa-sha2-256" {
		t.Errorf("sig algo %s", got)
	}
}

func TestDSA(t *testing.T) {
	// DSA keys are parsed and verified (crypto/dsa) so they can be
	// reported; generate a small test key quickly with fixed parameters
	// is not possible, so only exercise parsing of a synthetic key.
	p := new(big.Int).Lsh(big.NewInt(1), 1023)
	blob := (&sshwire.Writer{}).Str("ssh-dss").MPInt(p).MPInt(big.NewInt(7)).MPInt(big.NewInt(2)).MPInt(big.NewInt(5)).Bytes()
	k, err := sshkey.Parse(blob)
	if err != nil || k.Bits != 1024 {
		t.Fatalf("dsa: %v %v", k, err)
	}
	if err := sshkey.Verify(k, "ssh-dss", []byte("x"), (&sshwire.Writer{}).Str("ssh-dss").String(make([]byte, 40)).Bytes()); err == nil {
		t.Fatal("zero DSA signature accepted")
	}
	if err := sshkey.Verify(k, "ssh-dss", []byte("x"), (&sshwire.Writer{}).Str("ssh-dss").String(make([]byte, 39)).Bytes()); err == nil {
		t.Fatal("short DSA signature accepted")
	}
}

func TestMarshalRejectsUnknown(t *testing.T) {
	if _, err := sshkey.Marshal(crypto.PublicKey("x")); err == nil {
		t.Fatal("accepted")
	}
	k, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if _, err := sshkey.Marshal(&k.PublicKey); err == nil {
		t.Fatal("P-224 accepted")
	}
}
