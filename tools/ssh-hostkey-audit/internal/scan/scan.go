// Package scan runs the pre-authentication part of SSH handshakes against
// a server: identification strings, KEXINIT and one key exchange per host
// key type, so that every host key the server offers is collected and its
// signature over the exchange hash verified.
//
// It never authenticates and never sends NEWKEYS: each connection is
// closed with SSH_MSG_DISCONNECT right after the server's key exchange
// reply.
package scan

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/kex"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshkey"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshwire"
)

// Target is one SSH endpoint to scan.
type Target struct {
	Host string // name or address as given
	Port int
}

// String returns host:port (IPv6 literals bracketed).
func (t Target) String() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// ParseTarget parses "host", "host:port", "[v6]:port" or a bare IPv6
// literal.
func ParseTarget(s string, defPort int) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, errors.New("empty target")
	}
	if strings.Contains(s, "@") || strings.Contains(s, "/") || strings.ContainsAny(s, " \t") {
		return Target{}, fmt.Errorf("invalid target %q (expected host, host:port or [ipv6]:port)", s)
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return Target{Host: a.String(), Port: defPort}, nil
	}
	host, port := s, defPort
	if strings.HasPrefix(s, "[") || strings.Count(s, ":") == 1 {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return Target{}, fmt.Errorf("invalid target %q: %v", s, err)
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return Target{}, fmt.Errorf("invalid port in %q", s)
		}
		host, port = h, n
	}
	if host == "" {
		return Target{}, fmt.Errorf("invalid target %q", s)
	}
	if strings.Contains(host, ":") {
		a, err := netip.ParseAddr(host)
		if err != nil {
			return Target{}, fmt.Errorf("invalid IPv6 address in %q", s)
		}
		host = a.String()
	} else if !validHostname(host) {
		return Target{}, fmt.Errorf("invalid host name %q", s)
	}
	return Target{Host: strings.ToLower(strings.TrimSuffix(host, ".")), Port: port}, nil
}

func validHostname(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// HostKey is one host key collected from the server.
type HostKey struct {
	// Algorithm is the host key algorithm negotiated for this
	// connection (e.g. rsa-sha2-512, ssh-ed25519-cert-v01@openssh.com).
	Algorithm string `json:"algorithm"`
	// Kex is the key exchange method that was used.
	Kex string `json:"kex"`
	// Key is the decoded host key (nil if it could not be decoded).
	Key *sshkey.PublicKey `json:"-"`
	// Verified is true when the server's signature over the exchange
	// hash verified with this key: the server holds the private key.
	Verified bool `json:"signature_verified"`
	// Error explains why the key could not be collected or verified.
	Error string `json:"error,omitempty"`
}

// Result is the outcome of scanning one address of a target.
type Result struct {
	Target    Target            `json:"-"`
	Address   string            `json:"address,omitempty"`
	Ident     string            `json:"identification,omitempty"`
	Proto     string            `json:"protocol,omitempty"`
	Software  string            `json:"software,omitempty"`
	Comments  string            `json:"comments,omitempty"`
	Preamble  []string          `json:"preamble,omitempty"`
	KexInit   *sshwire.KexInit  `json:"-"`
	HostKeys  []HostKey         `json:"-"`
	Err       string            `json:"error,omitempty"`
	Elapsed   time.Duration     `json:"-"`
	Skipped   []string          `json:"unsupported_host_key_algorithms,omitempty"`
	ConnCount int               `json:"connections"`
	Extra     map[string]string `json:"-"`
}

// DialFunc opens a TCP connection.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Options configure a scan.
type Options struct {
	// Timeout bounds each connection (connect + handshake).
	Timeout time.Duration
	// Dial replaces net.Dialer.DialContext (tests).
	Dial DialFunc
	// Version is announced in the client identification string.
	Version string
	// Quick limits the scan to one connection (algorithm lists and the
	// preferred host key only).
	Quick bool
	// Delay is waited between two connections to the same server.
	Delay time.Duration
}

func (o *Options) dial(ctx context.Context, addr string) (net.Conn, error) {
	if o.Dial != nil {
		return o.Dial(ctx, "tcp", addr)
	}
	d := net.Dialer{}
	return d.DialContext(ctx, "tcp", addr)
}

func (o *Options) ident() string {
	v := o.Version
	if v == "" {
		v = "dev"
	}
	return "SSH-2.0-ssh-hostkey-audit_" + v
}

// hostKeyPreference orders the host key algorithms the scanner asks for
// within one key family, best first.
var hostKeyPreference = []string{
	"ssh-ed25519",
	"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
	"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa",
	"ssh-dss",
}

// rank returns the preference rank of a host key algorithm (certificates
// after plain keys), or -1 if the scanner cannot handle it.
func rank(algo string) int {
	base, cert := strings.CutSuffix(algo, sshkey.CertSuffix)
	for i, a := range hostKeyPreference {
		if a == base {
			if cert {
				return i + len(hostKeyPreference)
			}
			return i
		}
	}
	return -1
}

// Supported reports whether the scanner can collect keys for a host key
// algorithm.
func Supported(algo string) bool { return rank(algo) >= 0 }

// Scan collects the algorithm lists and every host key of one address.
func Scan(ctx context.Context, t Target, addr string, o Options) *Result {
	start := time.Now()
	res := &Result{Target: t, Address: addr}
	defer func() { res.Elapsed = time.Since(start) }()

	first, err := handshake(ctx, addr, "", o)
	res.ConnCount++
	if first == nil {
		res.Err = err.Error()
		return res
	}
	res.Ident, res.Proto, res.Software, res.Comments = first.ident, first.proto, first.software, first.comments
	res.Preamble = first.preamble
	res.KexInit = first.kexinit
	if first.kexinit == nil {
		res.Err = err.Error()
		return res
	}
	got := map[string]bool{}
	if first.hostKey != nil {
		res.HostKeys = append(res.HostKeys, *first.hostKey)
		got[family(first.hostKey.Algorithm)] = true
	} else if err != nil {
		// Algorithm lists are known but no key could be obtained.
		res.Err = err.Error()
	}
	// Remaining families, best algorithm of each.
	best := map[string]string{}
	for _, a := range first.kexinit.HostKeyAlgos {
		if !Supported(a) {
			res.Skipped = appendUniq(res.Skipped, a)
			continue
		}
		f := family(a)
		if cur, ok := best[f]; !ok || rank(a) < rank(cur) {
			best[f] = a
		}
	}
	var todo []string
	for f, a := range best {
		if !got[f] {
			todo = append(todo, a)
		}
	}
	sort.Slice(todo, func(i, j int) bool { return rank(todo[i]) < rank(todo[j]) })
	if o.Quick || first.hostKey == nil {
		return res
	}
	for _, algo := range todo {
		if ctx.Err() != nil {
			res.HostKeys = append(res.HostKeys, HostKey{Algorithm: algo, Error: "interrupted"})
			continue
		}
		if o.Delay > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(o.Delay):
			}
		}
		c, err := handshake(ctx, addr, algo, o)
		res.ConnCount++
		switch {
		case c != nil && c.hostKey != nil:
			res.HostKeys = append(res.HostKeys, *c.hostKey)
		case err != nil:
			res.HostKeys = append(res.HostKeys, HostKey{Algorithm: algo, Error: err.Error()})
		}
	}
	return res
}

// family groups host key algorithms that use the same key: rsa-sha2-256,
// rsa-sha2-512 and ssh-rsa share one RSA key; certificates form their own
// family.
func family(algo string) string {
	kt, _ := sshkey.KeyTypeForHostKeyAlgo(algo)
	return kt
}

func appendUniq(l []string, s string) []string {
	for _, x := range l {
		if x == s {
			return l
		}
	}
	return append(l, s)
}

type conn struct {
	ident, proto, software, comments string
	preamble                         []string
	kexinit                          *sshwire.KexInit
	hostKey                          *HostKey
}

// handshake runs one connection. It returns partial information (ident,
// KEXINIT) together with an error when the exchange fails later on.
func handshake(ctx context.Context, addr, wantAlgo string, o Options) (*conn, error) {
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	nc, err := o.dial(cctx, addr)
	if err != nil {
		return nil, describeNetErr("connect", err, ctx)
	}
	defer nc.Close()
	deadline, _ := cctx.Deadline()
	_ = nc.SetDeadline(deadline)
	stop := context.AfterFunc(cctx, func() { _ = nc.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	clientIdent := o.ident()
	if _, err := io.WriteString(nc, clientIdent+"\r\n"); err != nil {
		return nil, describeNetErr("send identification", err, ctx)
	}
	br := bufio.NewReaderSize(nc, 4096)
	ident, preamble, err := sshwire.ReadIdent(br)
	if err != nil {
		return nil, describeNetErr("read identification", err, ctx)
	}
	c := &conn{ident: sshwire.Printable(ident)}
	for _, p := range preamble {
		c.preamble = append(c.preamble, sshwire.Printable(p))
	}
	proto, sw, comments, err := sshwire.ParseIdent(ident)
	if err != nil {
		return c, err
	}
	c.proto, c.software, c.comments = sshwire.Printable(proto), sshwire.Printable(sw), sshwire.Printable(comments)
	if proto != "2.0" && proto != "1.99" {
		return c, fmt.Errorf("server speaks SSH protocol %s only", c.proto)
	}
	serverKexPayload, err := readUntil(br, sshwire.MsgKexInit)
	if err != nil {
		return c, describeNetErr("read KEXINIT", err, ctx)
	}
	ki, err := sshwire.ParseKexInit(serverKexPayload)
	if err != nil {
		return c, err
	}
	c.kexinit = ki

	kexName := sshwire.Negotiate(kex.Preferred, ki.KexAlgos)
	if kexName == "" {
		return c, fmt.Errorf("no key exchange method in common with the server (server offers %s)", strings.Join(ki.KexAlgos, ","))
	}
	algo := wantAlgo
	if algo == "" {
		for _, a := range ki.HostKeyAlgos {
			if Supported(a) && (algo == "" || rank(a) < rank(algo)) {
				algo = a
			}
		}
		if algo == "" {
			return c, fmt.Errorf("no supported host key algorithm (server offers %s)", strings.Join(ki.HostKeyAlgos, ","))
		}
	} else if !contains(ki.HostKeyAlgos, algo) {
		return c, fmt.Errorf("server no longer offers %s", algo)
	}

	// Our KEXINIT mirrors the server's cipher, MAC and compression lists
	// so that negotiation always succeeds: none of them is ever used,
	// because the connection is closed before NEWKEYS.
	mine := &sshwire.KexInit{
		KexAlgos:                []string{kexName},
		HostKeyAlgos:            []string{algo},
		CiphersClientServer:     ki.CiphersClientServer,
		CiphersServerClient:     ki.CiphersServerClient,
		MACsClientServer:        ki.MACsClientServer,
		MACsServerClient:        ki.MACsServerClient,
		CompressionClientServer: ki.CompressionClientServer,
		CompressionServerClient: ki.CompressionServerClient,
	}
	if _, err := rand.Read(mine.Cookie[:]); err != nil {
		return c, err
	}
	clientKexPayload := mine.Marshal()
	kc, err := kex.NewClient(kexName)
	if err != nil {
		return c, err
	}
	if err := sshwire.WritePacket(nc, clientKexPayload); err != nil {
		return c, describeNetErr("send KEXINIT", err, ctx)
	}
	if err := sshwire.WritePacket(nc, kc.InitPayload()); err != nil {
		return c, describeNetErr("send key exchange", err, ctx)
	}
	replyPayload, err := readUntil(br, sshwire.MsgKexReply31)
	if err != nil {
		return c, describeNetErr("read key exchange reply ("+kexName+", "+algo+")", err, ctx)
	}
	hk := &HostKey{Algorithm: algo, Kex: kexName}
	c.hostKey = hk
	reply, err := kc.Finish(kex.Transcript{
		ClientIdent: clientIdent, ServerIdent: ident,
		ClientKexInit: clientKexPayload, ServerKexInit: serverKexPayload,
	}, replyPayload)
	if err != nil {
		hk.Error = err.Error()
		return c, nil
	}
	key, err := sshkey.Parse(reply.HostKey)
	if err != nil {
		hk.Error = "cannot decode host key: " + err.Error()
		return c, nil
	}
	hk.Key = key
	if want, _ := sshkey.KeyTypeForHostKeyAlgo(algo); want != key.Type {
		hk.Error = fmt.Sprintf("server sent a %s key for host key algorithm %s", key.Type, algo)
		return c, nil
	}
	if err := sshkey.Verify(key, sshkey.SigAlgoForHostKeyAlgo(algo), reply.H, reply.Signature); err != nil {
		hk.Error = "exchange hash signature: " + err.Error()
	} else {
		hk.Verified = true
	}
	_ = sshwire.WritePacket(nc, sshwire.Disconnect("host key audit complete"))
	return c, nil
}

// readUntil reads packets until one with message number want; IGNORE,
// DEBUG and UNIMPLEMENTED are skipped and DISCONNECT becomes an error.
func readUntil(r io.Reader, want byte) ([]byte, error) {
	for i := 0; i < 64; i++ {
		p, err := sshwire.ReadPacket(r)
		if err != nil {
			return nil, err
		}
		if len(p) == 0 {
			return nil, errors.New("empty packet")
		}
		switch p[0] {
		case want:
			return p, nil
		case sshwire.MsgIgnore, sshwire.MsgDebug, sshwire.MsgUnimpl:
			continue
		case sshwire.MsgDisconnect:
			return nil, errors.New("server sent " + sshwire.DisconnectReason(p))
		default:
			return nil, fmt.Errorf("unexpected message %d (expected %d)", p[0], want)
		}
	}
	return nil, errors.New("too many packets without progress")
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func describeNetErr(step string, err error, parent context.Context) error {
	if parent.Err() != nil {
		return fmt.Errorf("%s: interrupted", step)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: timeout", step)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%s: connection closed by the server", step)
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return fmt.Errorf("%s: connection reset by the server", step)
	}
	return fmt.Errorf("%s: %v", step, err)
}
