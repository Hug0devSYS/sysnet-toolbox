// Package sshtest provides an in-process SSH server that performs the
// pre-authentication handshake (identification, KEXINIT, one key
// exchange) with configurable algorithms, host keys and faults, for the
// tests of ssh-hostkey-audit.
package sshtest

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/kex"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshkey"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshwire"
)

// Key is a host key usable by the server.
type Key struct {
	Signer crypto.Signer
	Blob   []byte // public key or certificate blob sent as K_S
}

// NewKey wraps a private key (ed25519.PrivateKey, *rsa.PrivateKey,
// *ecdsa.PrivateKey).
func NewKey(tb testing.TB, priv crypto.Signer) *Key {
	tb.Helper()
	blob, err := sshkey.Marshal(priv.Public())
	if err != nil {
		tb.Fatal(err)
	}
	return &Key{Signer: priv, Blob: blob}
}

var (
	keyCacheMu sync.Mutex
	keyCache   = map[string]crypto.Signer{}
)

// GenKey returns a (cached per name) private key: "ed25519", "rsa2048",
// "rsa1024", "rsa3072", "p256", "p384", "p521"; any suffix after "#"
// makes a distinct key of the same kind.
func GenKey(tb testing.TB, name string) crypto.Signer {
	tb.Helper()
	keyCacheMu.Lock()
	defer keyCacheMu.Unlock()
	if k, ok := keyCache[name]; ok {
		return k
	}
	kind, _, _ := strings.Cut(name, "#")
	var k crypto.Signer
	var err error
	switch kind {
	case "ed25519":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	case "rsa1024":
		k, err = rsa.GenerateKey(rand.Reader, 1024)
	case "rsa2048":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa3072":
		k, err = rsa.GenerateKey(rand.Reader, 3072)
	case "p256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "p521":
		k, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	default:
		tb.Fatalf("unknown key kind %q", kind)
	}
	if err != nil {
		tb.Fatal(err)
	}
	keyCache[name] = k
	return k
}

// Sign produces an SSH signature blob for algo over data.
func Sign(tb testing.TB, s crypto.Signer, algo string, data []byte) []byte {
	tb.Helper()
	w := &sshwire.Writer{}
	w.Str(algo)
	switch k := s.(type) {
	case ed25519.PrivateKey:
		w.String(ed25519.Sign(k, data))
	case *rsa.PrivateKey:
		var h crypto.Hash
		var d []byte
		switch algo {
		case "ssh-rsa":
			s := sha1.Sum(data)
			h, d = crypto.SHA1, s[:]
		case "rsa-sha2-256":
			s := sha256.Sum256(data)
			h, d = crypto.SHA256, s[:]
		default:
			s := sha512.Sum512(data)
			h, d = crypto.SHA512, s[:]
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, k, h, d)
		if err != nil {
			tb.Fatal(err)
		}
		w.String(sig)
	case *ecdsa.PrivateKey:
		var d []byte
		switch k.Curve.Params().BitSize {
		case 256:
			s := sha256.Sum256(data)
			d = s[:]
		case 384:
			s := sha512.Sum384(data)
			d = s[:]
		default:
			s := sha512.Sum512(data)
			d = s[:]
		}
		r, ss, err := ecdsa.Sign(rand.Reader, k, d)
		if err != nil {
			tb.Fatal(err)
		}
		w.String((&sshwire.Writer{}).MPInt(r).MPInt(ss).Bytes())
	default:
		tb.Fatalf("unsupported signer %T", s)
	}
	return w.Bytes()
}

// CertOptions describe a test certificate.
type CertOptions struct {
	Type        uint32 // default host
	KeyID       string
	Serial      uint64
	Principals  []string
	ValidAfter  uint64
	ValidBefore uint64 // 0 -> forever
	SigAlgo     string // default: CA key type (rsa-sha2-512 for RSA)
	Corrupt     bool   // flip a bit in the CA signature
}

// MakeCert builds an OpenSSH certificate for the key, signed by ca.
func MakeCert(tb testing.TB, key crypto.Signer, ca crypto.Signer, o CertOptions) []byte {
	tb.Helper()
	pub, err := sshkey.Marshal(key.Public())
	if err != nil {
		tb.Fatal(err)
	}
	r := sshwire.NewReader(pub)
	typ := string(r.String())
	fields := r.Rest()
	caBlob, err := sshkey.Marshal(ca.Public())
	if err != nil {
		tb.Fatal(err)
	}
	if o.Type == 0 {
		o.Type = sshkey.CertTypeHost
	}
	if o.ValidBefore == 0 {
		o.ValidBefore = ^uint64(0)
	}
	var principals sshwire.Writer
	for _, p := range o.Principals {
		principals.Str(p)
	}
	w := &sshwire.Writer{}
	w.Str(typ + sshkey.CertSuffix).String([]byte("nonce-0123456789abcdef0123456789")).Raw(fields)
	w.Uint64(o.Serial).Uint32(o.Type).Str(o.KeyID).String(principals.Bytes())
	w.Uint64(o.ValidAfter).Uint64(o.ValidBefore).String(nil).String(nil).String(nil).String(caBlob)
	algo := o.SigAlgo
	if algo == "" {
		algo = string(sshwire.NewReader(caBlob).String())
		if algo == sshkey.TypeRSA {
			algo = "rsa-sha2-512"
		}
	}
	sig := Sign(tb, ca, algo, w.Bytes())
	if o.Corrupt {
		sig[len(sig)-1] ^= 1
	}
	w.String(sig)
	return w.Bytes()
}

// Server is a fake SSH server.
type Server struct {
	Ident    string
	Preamble []string
	// Kex, Ciphers, MACs and Compression are the KEXINIT lists (defaults
	// are a modern OpenSSH-like configuration).
	Kex, Ciphers, MACs, Compression []string
	// HostKeys maps a host key algorithm to the key used for it.
	HostKeys map[string]*Key
	// Faults.
	BadSignature  bool   // corrupt the exchange hash signature
	WrongKeyBlob  []byte // send this K_S instead of the configured key
	DisconnectMsg string // send DISCONNECT instead of the KEX reply
	CloseAfterID  bool   // close right after the identification
	Hang          bool   // never send anything
	Garbage       string // send this instead of an SSH identification
	IgnoreBefore  int    // number of SSH_MSG_IGNORE before KEXINIT

	Conns atomic.Int32
}

// Start listens on 127.0.0.1 and returns the address. It may be called
// several times: each call adds a listener serving the same keys.
func (s *Server) Start(tb testing.TB) string {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	if s.Ident == "" {
		s.Ident = "SSH-2.0-OpenSSH_9.9 test"
	}
	if s.Kex == nil {
		s.Kex = []string{"mlkem768x25519-sha256", "curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256", "kex-strict-s-v00@openssh.com"}
	}
	if s.Ciphers == nil {
		s.Ciphers = []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr"}
	}
	if s.MACs == nil {
		s.MACs = []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"}
	}
	if s.Compression == nil {
		s.Compression = []string{"none", "zlib@openssh.com"}
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.Conns.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				s.serve(tb, c)
			}()
		}
	}()
	tb.Cleanup(func() { ln.Close(); wg.Wait() })
	return ln.Addr().String()
}

func (s *Server) hostKeyAlgos() []string {
	var out []string
	for _, a := range []string{
		"ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"rsa-sha2-512-cert-v01@openssh.com", "ssh-ed25519", "ecdsa-sha2-nistp256",
		"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-dss",
	} {
		if s.HostKeys[a] != nil {
			out = append(out, a)
		}
	}
	for a := range s.HostKeys {
		found := false
		for _, o := range out {
			found = found || o == a
		}
		if !found {
			out = append(out, a)
		}
	}
	return out
}

func (s *Server) serve(tb testing.TB, c net.Conn) {
	if s.Hang {
		_, _ = io.Copy(io.Discard, c)
		return
	}
	if s.Garbage != "" {
		_, _ = io.WriteString(c, s.Garbage)
		return
	}
	for _, p := range s.Preamble {
		_, _ = io.WriteString(c, p+"\r\n")
	}
	_, _ = io.WriteString(c, s.Ident+"\r\n")
	if s.CloseAfterID {
		return
	}
	br := bufio.NewReader(c)
	clientIdent, _, err := sshwire.ReadIdent(br)
	if err != nil {
		return
	}
	for i := 0; i < s.IgnoreBefore; i++ {
		_ = sshwire.WritePacket(c, (&sshwire.Writer{}).Byte(sshwire.MsgIgnore).Str("x").Bytes())
	}
	ki := &sshwire.KexInit{
		KexAlgos: s.Kex, HostKeyAlgos: s.hostKeyAlgos(),
		CiphersClientServer: s.Ciphers, CiphersServerClient: s.Ciphers,
		MACsClientServer: s.MACs, MACsServerClient: s.MACs,
		CompressionClientServer: s.Compression, CompressionServerClient: s.Compression,
	}
	_, _ = rand.Read(ki.Cookie[:])
	serverKexInit := ki.Marshal()
	if err := sshwire.WritePacket(c, serverKexInit); err != nil {
		return
	}
	clientKexInit, err := sshwire.ReadPacket(br)
	if err != nil {
		return
	}
	cki, err := sshwire.ParseKexInit(clientKexInit)
	if err != nil {
		return
	}
	kexName := sshwire.Negotiate(cki.KexAlgos, s.Kex)
	algo := sshwire.Negotiate(cki.HostKeyAlgos, ki.HostKeyAlgos)
	if kexName == "" || algo == "" {
		_ = sshwire.WritePacket(c, sshwire.Disconnect("no matching algorithm"))
		return
	}
	init, err := sshwire.ReadPacket(br)
	if err != nil {
		return
	}
	if s.DisconnectMsg != "" {
		_ = sshwire.WritePacket(c, sshwire.Disconnect(s.DisconnectMsg))
		return
	}
	hk := s.HostKeys[algo]
	ks := hk.Blob
	if s.WrongKeyBlob != nil {
		ks = s.WrongKeyBlob
	}
	pub, h, err := kex.ServerExchange(kexName, kex.Transcript{
		ClientIdent: clientIdent, ServerIdent: s.Ident,
		ClientKexInit: clientKexInit, ServerKexInit: serverKexInit,
	}, ks, init)
	if err != nil {
		return
	}
	sig := Sign(tb, hk.Signer, sshkey.SigAlgoForHostKeyAlgo(algo), h)
	if s.BadSignature {
		sig[len(sig)-1] ^= 1
	}
	reply := (&sshwire.Writer{}).Byte(sshwire.MsgKexReply31).String(ks).Raw(pub).String(sig).Bytes()
	_ = sshwire.WritePacket(c, reply)
	// Wait for the client's DISCONNECT or EOF.
	_, _ = sshwire.ReadPacket(br)
}
