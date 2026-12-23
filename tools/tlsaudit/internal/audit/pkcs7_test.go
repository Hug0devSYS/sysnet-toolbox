package audit

import (
	"crypto/tls"
	"encoding/asn1"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/tlsaudit/internal/testpki"
)

// buildPKCS7 builds a certs-only SignedData like `openssl crl2pkcs7 -nocrl`.
func buildPKCS7(t *testing.T, ders ...[]byte) []byte {
	t.Helper()
	var certs []byte
	for _, d := range ders {
		certs = append(certs, d...)
	}
	mustMarshal := func(v any) []byte {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sd := mustMarshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: concat(
		mustMarshal(1),
		mustMarshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true}),
		mustMarshal(struct{ OID asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}}),
		mustMarshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certs}),
		mustMarshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true}),
	)})
	return mustMarshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: concat(
		mustMarshal(oidSignedData),
		mustMarshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sd}),
	)})
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestParseIssuerCertsOpenSSLFixtures(t *testing.T) {
	// Produced by `openssl crl2pkcs7 -nocrl -certfile a.pem -certfile b.pem`.
	der, err := os.ReadFile("testdata/issuers.p7c")
	if err != nil {
		t.Fatal(err)
	}
	certs, err := parseIssuerCerts(der)
	if err != nil || len(certs) != 2 || certs[0].Subject.CommonName != "tlsaudit test intermediate A" || certs[1].Subject.CommonName != "tlsaudit test intermediate B" {
		t.Fatalf("DER p7c: %v %v", certs, err)
	}
	pemData, err := os.ReadFile("testdata/issuers.p7b")
	if err != nil {
		t.Fatal(err)
	}
	certs, err = parseIssuerCerts(pemData)
	if err != nil || len(certs) != 1 || certs[0].Subject.CommonName != "tlsaudit test intermediate A" {
		t.Fatalf("PEM PKCS7: %v %v", certs, err)
	}
}

func TestParseIssuerCertsRejectsGarbage(t *testing.T) {
	der, _ := os.ReadFile("testdata/issuers.p7c")
	for name, b := range map[string][]byte{
		"empty":     nil,
		"html":      []byte("<html>not found</html>"),
		"truncated": der[:len(der)/2],
		"trailing":  append(append([]byte(nil), der...), 0, 0),
		"no-certs":  buildPKCS7(t),
	} {
		if certs, err := parseIssuerCerts(b); err == nil {
			t.Errorf("%s: accepted (%d certs)", name, len(certs))
		}
	}
	// Mutations must never panic.
	for i := 0; i < len(der); i++ {
		m := append([]byte(nil), der...)
		m[i] ^= 0xff
		_, _ = parseIssuerCerts(m)
		_, _ = parsePKCS7Certs(m[:i])
	}
}

func TestAIAPKCS7(t *testing.T) {
	var body []byte
	aia := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pkcs7-mime")
		_, _ = w.Write(body)
	}))
	defer aia.Close()
	pki := testpki.NewPKI(t, testpki.Options{IssuingURL: []string{aia.URL + "/inter.p7c"}})
	addr := testpki.Serve(t, &tls.Config{Certificates: []tls.Certificate{pki.TLSCert()}})
	for name, b := range map[string][]byte{
		"der": buildPKCS7(t, pki.Root.Cert.Raw, pki.Inter.Cert.Raw),
		"pem": pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: buildPKCS7(t, pki.Inter.Cert.Raw)}),
	} {
		body = b
		a := auditor(pki.Pool())
		a.Opts.FetchAIA = true
		r := run(t, a, addr, "www.example.test")
		if r.Chain.Status != ChainIncomplete || !has(r, CheckChain, SevError, "found via AIA") || len(r.Chain.Verified) != 3 {
			t.Fatalf("%s: AIA with PKCS#7\n%s", name, dump(r))
		}
		if strings.Contains(dump(r), "download") {
			t.Fatalf("%s: download reported as failed\n%s", name, dump(r))
		}
	}
}
