// Package dane matches DANE TLSA records (RFC 6698, RFC 7671, RFC 7672)
// against certificate chains and probes SMTP servers with STARTTLS to
// obtain the chain they present.
package dane

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
)

// TLSA usages, selectors and matching types.
const (
	UsagePKIXTA = 0
	UsagePKIXEE = 1
	UsageDANETA = 2
	UsageDANEEE = 3
)

// Usable reports whether an SMTP client applying RFC 7672 can use a TLSA
// record, and why not.
func Usable(t *dnswire.TLSA) (bool, string) {
	switch t.Usage {
	case UsageDANETA, UsageDANEEE:
	case UsagePKIXTA, UsagePKIXEE:
		return false, fmt.Sprintf("usage %d (PKIX-%s) is not usable for SMTP (RFC 7672 3.1.3)", t.Usage, map[uint8]string{0: "TA", 1: "EE"}[t.Usage])
	default:
		return false, fmt.Sprintf("unknown usage %d", t.Usage)
	}
	if t.Selector > 1 {
		return false, fmt.Sprintf("unknown selector %d", t.Selector)
	}
	switch t.MatchingType {
	case 0:
		if len(t.Data) == 0 {
			return false, "empty association data"
		}
	case 1:
		if len(t.Data) != sha256.Size {
			return false, fmt.Sprintf("SHA-256 association data is %d bytes, want %d", len(t.Data), sha256.Size)
		}
	case 2:
		if len(t.Data) != sha512.Size {
			return false, fmt.Sprintf("SHA-512 association data is %d bytes, want %d", len(t.Data), sha512.Size)
		}
	default:
		return false, fmt.Sprintf("unknown matching type %d", t.MatchingType)
	}
	return true, ""
}

// Association computes the association data of cert for a selector and
// matching type.
func Association(cert *x509.Certificate, selector, mtype uint8) []byte {
	var data []byte
	switch selector {
	case 0:
		data = cert.Raw
	case 1:
		data = cert.RawSubjectPublicKeyInfo
	default:
		return nil
	}
	switch mtype {
	case 0:
		return data
	case 1:
		h := sha256.Sum256(data)
		return h[:]
	case 2:
		h := sha512.Sum512(data)
		return h[:]
	}
	return nil
}

// Match reports whether a usable TLSA record matches the chain presented
// by a server (leaf first). DANE-EE matches the leaf only; DANE-TA matches
// any certificate above the leaf, which must then chain to it (checked by
// signature, not by name or validity: RFC 7672 3.1.2).
func Match(t *dnswire.TLSA, chain []*x509.Certificate) bool {
	if ok, _ := Usable(t); !ok || len(chain) == 0 {
		return false
	}
	switch t.Usage {
	case UsageDANEEE:
		return bytes.Equal(Association(chain[0], t.Selector, t.MatchingType), t.Data)
	case UsageDANETA:
		for i := 1; i < len(chain); i++ {
			if bytes.Equal(Association(chain[i], t.Selector, t.MatchingType), t.Data) {
				return chainsTo(chain[:i+1])
			}
		}
	}
	return false
}

// chainsTo checks that each certificate is signed by the next one.
func chainsTo(chain []*x509.Certificate) bool {
	for i := 0; i+1 < len(chain); i++ {
		if err := chain[i].CheckSignatureFrom(chain[i+1]); err != nil {
			return false
		}
	}
	return true
}

// SMTPResult is the outcome of a STARTTLS probe.
type SMTPResult struct {
	Host       string              `json:"host"`
	Addr       string              `json:"address,omitempty"`
	Banner     string              `json:"banner,omitempty"`
	STARTTLS   bool                `json:"starttls"`
	TLSVersion string              `json:"tls_version,omitempty"`
	Cipher     string              `json:"cipher,omitempty"`
	Subject    string              `json:"subject,omitempty"`
	Issuer     string              `json:"issuer,omitempty"`
	NotAfter   *time.Time          `json:"not_after,omitempty"`
	PKIXValid  bool                `json:"pkix_valid"`
	PKIXError  string              `json:"pkix_error,omitempty"`
	Error      string              `json:"error,omitempty"`
	Chain      []*x509.Certificate `json:"-"`
	TLSVer     uint16              `json:"-"`
}

// Prober performs SMTP STARTTLS probes. It never sends MAIL FROM: the
// dialog is banner, EHLO, STARTTLS, TLS handshake, QUIT.
type Prober struct {
	Port    int
	Helo    string
	Timeout time.Duration
	// Roots verifies the PKIX chain; nil means the system roots.
	Roots *x509.CertPool
	// Dial overrides the dialer (tests).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Now overrides the clock for PKIX validation (tests).
	Now func() time.Time
}

// Probe connects to the first reachable address of host.
func (p *Prober) Probe(ctx context.Context, host string, addrs []netip.Addr) *SMTPResult {
	res := &SMTPResult{Host: strings.TrimSuffix(host, ".")}
	if len(addrs) == 0 {
		res.Error = "no address"
		return res
	}
	var errs []string
	for _, a := range addrs {
		if ctx.Err() != nil {
			break
		}
		r, err := p.probeAddr(ctx, res.Host, a)
		if err == nil {
			return r
		}
		errs = append(errs, fmt.Sprintf("%s: %v", a, err))
		if r != nil && r.Banner != "" {
			// The server answered: report its failure, do not try the
			// other addresses.
			r.Error = err.Error()
			return r
		}
	}
	if ctx.Err() != nil {
		errs = append(errs, ctx.Err().Error())
	}
	res.Error = strings.Join(errs, "; ")
	return res
}

func (p *Prober) timeout() time.Duration {
	if p.Timeout <= 0 {
		return 10 * time.Second
	}
	return p.Timeout
}

func (p *Prober) probeAddr(ctx context.Context, host string, a netip.Addr) (*SMTPResult, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()
	port := p.Port
	if port == 0 {
		port = 25
	}
	addr := net.JoinHostPort(a.String(), strconv.Itoa(port))
	dial := p.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	res := &SMTPResult{Host: host, Addr: addr}
	br := bufio.NewReader(conn)
	code, lines, err := readReply(br)
	if err != nil {
		return nil, fmt.Errorf("reading banner: %w", err)
	}
	res.Banner = lines[0]
	if code != 220 {
		return res, fmt.Errorf("banner %d %s", code, lines[0])
	}
	helo := p.Helo
	if helo == "" {
		helo = "mail-dns-audit.invalid"
	}
	if _, err := fmt.Fprintf(conn, "EHLO %s\r\n", helo); err != nil {
		return res, err
	}
	code, lines, err = readReply(br)
	if err != nil {
		return res, fmt.Errorf("reading EHLO reply: %w", err)
	}
	if code != 250 {
		return res, fmt.Errorf("EHLO rejected: %d %s", code, lines[0])
	}
	for _, l := range lines[1:] {
		if f := strings.Fields(l); len(f) > 0 && strings.EqualFold(f[0], "STARTTLS") {
			res.STARTTLS = true
		}
	}
	if !res.STARTTLS {
		_, _ = fmt.Fprint(conn, "QUIT\r\n")
		return res, nil
	}
	if _, err := fmt.Fprint(conn, "STARTTLS\r\n"); err != nil {
		return res, err
	}
	code, lines, err = readReply(br)
	if err != nil {
		return res, fmt.Errorf("reading STARTTLS reply: %w", err)
	}
	if code != 220 {
		return res, fmt.Errorf("STARTTLS refused: %d %s", code, lines[0])
	}
	if br.Buffered() > 0 {
		return res, errors.New("server sent data before the TLS handshake (STARTTLS injection risk)")
	}
	// Verification is done below, separately for PKIX and DANE: the
	// handshake itself must accept any chain to obtain it.
	tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) //nolint:gosec // chain verified explicitly below
	if err := tc.HandshakeContext(ctx); err != nil {
		return res, fmt.Errorf("TLS handshake: %w", err)
	}
	st := tc.ConnectionState()
	res.TLSVer = st.Version
	res.TLSVersion = tls.VersionName(st.Version)
	res.Cipher = tls.CipherSuiteName(st.CipherSuite)
	res.Chain = st.PeerCertificates
	if len(res.Chain) > 0 {
		leaf := res.Chain[0]
		res.Subject = leaf.Subject.String()
		res.Issuer = leaf.Issuer.String()
		na := leaf.NotAfter
		res.NotAfter = &na
		inter := x509.NewCertPool()
		for _, c := range res.Chain[1:] {
			inter.AddCert(c)
		}
		opts := x509.VerifyOptions{DNSName: host, Roots: p.Roots, Intermediates: inter}
		if p.Now != nil {
			opts.CurrentTime = p.Now()
		}
		if _, err := leaf.Verify(opts); err != nil {
			res.PKIXError = err.Error()
		} else {
			res.PKIXValid = true
		}
	}
	_, _ = fmt.Fprint(tc, "QUIT\r\n")
	return res, nil
}

// readReply reads a (possibly multi-line) SMTP reply and returns the code
// and the text of each line.
func readReply(br *bufio.Reader) (int, []string, error) {
	var lines []string
	code := 0
	for i := 0; i < 100; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return 0, nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 3 {
			return 0, nil, fmt.Errorf("malformed reply %q", line)
		}
		c, err := strconv.Atoi(line[:3])
		if err != nil || c < 200 || c > 599 {
			return 0, nil, fmt.Errorf("malformed reply %q", line)
		}
		if code != 0 && c != code {
			return 0, nil, fmt.Errorf("inconsistent reply codes %d and %d", code, c)
		}
		code = c
		text := ""
		if len(line) > 4 {
			text = line[4:]
		}
		lines = append(lines, text)
		if len(line) == 3 || line[3] == ' ' {
			return code, lines, nil
		}
		if line[3] != '-' {
			return 0, nil, fmt.Errorf("malformed reply %q", line)
		}
	}
	return 0, nil, errors.New("reply longer than 100 lines")
}
