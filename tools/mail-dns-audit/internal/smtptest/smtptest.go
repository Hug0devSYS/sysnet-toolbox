// Package smtptest provides a throw-away PKI and a minimal SMTP server with
// STARTTLS for tests.
package smtptest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

// TestPKI is a throw-away CA and leaf certificate for tests.
type TestPKI struct {
	CA, Leaf *x509.Certificate
	Pool     *x509.CertPool
	Cert     tls.Certificate
}

// NewTestPKI issues a leaf for names, valid from notBefore to notAfter.
func NewTestPKI(names []string, notBefore, notAfter time.Time) (*TestPKI, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Mail CA"},
		NotBefore: notBefore.Add(-time.Hour), NotAfter: notAfter.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &TestPKI{CA: ca, Leaf: leaf, Pool: pool,
		Cert: tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey, Leaf: leaf}}, nil
}

// Options change the behaviour of a TestSMTP for new connections.
type Options struct {
	// NoSTARTTLS hides the STARTTLS extension.
	NoSTARTTLS bool
	// Banner overrides the greeting line.
	Banner string
	// Inject sends extra bytes right after the STARTTLS 220 reply.
	Inject string
}

// TestSMTP is a minimal SMTP server for tests.
type TestSMTP struct {
	ln       net.Listener
	cert     *tls.Certificate
	wg       sync.WaitGroup
	mu       sync.Mutex
	opts     Options
	commands []string
}

// Set replaces the options used by new connections.
func (s *TestSMTP) Set(o Options) {
	s.mu.Lock()
	s.opts = o
	s.mu.Unlock()
}

// Commands returns the commands received so far, in order. Call Close
// first to be sure every connection has been fully processed.
func (s *TestSMTP) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

// StartTestSMTP listens on 127.0.0.1 with the given certificate.
func StartTestSMTP(cert *tls.Certificate) (*TestSMTP, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &TestSMTP{ln: ln, cert: cert}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// Port returns the listening port.
func (s *TestSMTP) Port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// Close stops the server and waits for open connections to finish. It may
// be called more than once.
func (s *TestSMTP) Close() { _ = s.ln.Close(); s.wg.Wait() }

func (s *TestSMTP) record(c string) {
	s.mu.Lock()
	s.commands = append(s.commands, c)
	s.mu.Unlock()
}

func (s *TestSMTP) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(c)
		}()
	}
}

func (s *TestSMTP) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	s.mu.Lock()
	o := s.opts
	s.mu.Unlock()
	banner := o.Banner
	if banner == "" {
		banner = "220 mx.example.com ESMTP test"
	}
	fmt.Fprintf(c, "%s\r\n", banner)
	var conn net.Conn = c
	br := bufio.NewReader(conn)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		s.record(cmd)
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			fmt.Fprint(conn, "250-mx.example.com\r\n250-PIPELINING\r\n")
			if !o.NoSTARTTLS && s.cert != nil {
				fmt.Fprint(conn, "250-STARTTLS\r\n")
			}
			fmt.Fprint(conn, "250 8BITMIME\r\n")
		case cmd == "STARTTLS":
			fmt.Fprint(conn, "220 2.0.0 Ready to start TLS\r\n"+o.Inject)
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*s.cert}})
			if err := tc.Handshake(); err != nil {
				return
			}
			conn = tc
			br = bufio.NewReader(conn)
		case cmd == "QUIT":
			fmt.Fprint(conn, "221 2.0.0 Bye\r\n")
			return
		default:
			fmt.Fprint(conn, "502 5.5.2 not implemented\r\n")
		}
	}
}
