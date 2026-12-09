// Package kex implements the key exchange methods ssh-hostkey-audit uses
// to obtain a server's host key and its signature over the exchange hash:
// curve25519-sha256 (RFC 8731), ecdh-sha2-nistp256/384/521 (RFC 5656) and
// the finite-field Diffie-Hellman groups 1, 14, 16 and 18 (RFC 4253,
// RFC 8268).
//
// Only the public part of the exchange is used: the shared secret is
// needed to compute the exchange hash that the host key signs (proving the
// server holds the private key), and is then discarded. No session keys
// are ever derived.
//
// The server half exists for the in-process test server.
package kex

import (
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"

	// Register the hash functions used by crypto.Hash.New.
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshwire"
)

type kind int

const (
	kindECDH kind = iota
	kindDH
)

type method struct {
	kind  kind
	hash  crypto.Hash
	curve ecdh.Curve
	p     *big.Int
}

var methods = map[string]method{}

// Preferred is the client preference order. Methods offered by the
// scanner are only a means to obtain the host key; the audit itself uses
// the server's complete KEXINIT list.
var Preferred = []string{
	"curve25519-sha256",
	"curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp256",
	"ecdh-sha2-nistp384",
	"ecdh-sha2-nistp521",
	"diffie-hellman-group14-sha256",
	"diffie-hellman-group16-sha512",
	"diffie-hellman-group18-sha512",
	"diffie-hellman-group14-sha1",
	"diffie-hellman-group1-sha1",
}

func mustPrime(s string) *big.Int {
	p, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("kex: bad prime")
	}
	return p
}

func init() {
	methods["curve25519-sha256"] = method{kind: kindECDH, hash: crypto.SHA256, curve: ecdh.X25519()}
	methods["curve25519-sha256@libssh.org"] = methods["curve25519-sha256"]
	methods["ecdh-sha2-nistp256"] = method{kind: kindECDH, hash: crypto.SHA256, curve: ecdh.P256()}
	methods["ecdh-sha2-nistp384"] = method{kind: kindECDH, hash: crypto.SHA384, curve: ecdh.P384()}
	methods["ecdh-sha2-nistp521"] = method{kind: kindECDH, hash: crypto.SHA512, curve: ecdh.P521()}
	g1, g14, g16, g18 := mustPrime(primeGroup1), mustPrime(primeGroup14), mustPrime(primeGroup16), mustPrime(primeGroup18)
	methods["diffie-hellman-group1-sha1"] = method{kind: kindDH, hash: crypto.SHA1, p: g1}
	methods["diffie-hellman-group14-sha1"] = method{kind: kindDH, hash: crypto.SHA1, p: g14}
	methods["diffie-hellman-group14-sha256"] = method{kind: kindDH, hash: crypto.SHA256, p: g14}
	methods["diffie-hellman-group16-sha512"] = method{kind: kindDH, hash: crypto.SHA512, p: g16}
	methods["diffie-hellman-group18-sha512"] = method{kind: kindDH, hash: crypto.SHA512, p: g18}
}

// Supported reports whether the scanner can run a key exchange method.
func Supported(name string) bool { _, ok := methods[name]; return ok }

// PrimeBits returns the modulus size of a finite-field method (0 for
// ECDH methods or unknown names).
func PrimeBits(name string) int {
	if m, ok := methods[name]; ok && m.kind == kindDH {
		return m.p.BitLen()
	}
	return 0
}

// Client holds one side of an exchange in progress.
type Client struct {
	name   string
	m      method
	ecPriv *ecdh.PrivateKey
	x, e   *big.Int
}

// NewClient starts a key exchange with the named method.
func NewClient(name string) (*Client, error) {
	m, ok := methods[name]
	if !ok {
		return nil, fmt.Errorf("unsupported key exchange %q", name)
	}
	c := &Client{name: name, m: m}
	switch m.kind {
	case kindECDH:
		k, err := m.curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		c.ecPriv = k
	case kindDH:
		x, e, err := dhKeyPair(m.p)
		if err != nil {
			return nil, err
		}
		c.x, c.e = x, e
	}
	return c, nil
}

func dhKeyPair(p *big.Int) (x, e *big.Int, err error) {
	// 512-bit exponents exceed twice the security strength of every
	// group used here (RFC 8268 recommends >= 2*security bits).
	limit := new(big.Int).Lsh(big.NewInt(1), 512)
	for {
		x, err = rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, nil, err
		}
		if x.BitLen() > 256 {
			break
		}
	}
	e = new(big.Int).Exp(big.NewInt(2), x, p)
	return x, e, nil
}

// InitPayload returns the SSH_MSG_KEX_ECDH_INIT / KEXDH_INIT payload.
func (c *Client) InitPayload() []byte {
	w := &sshwire.Writer{}
	w.Byte(sshwire.MsgKexInit30)
	if c.m.kind == kindECDH {
		w.String(c.ecPriv.PublicKey().Bytes())
	} else {
		w.MPInt(c.e)
	}
	return w.Bytes()
}

// Reply is the decoded server reply.
type Reply struct {
	HostKey   []byte // K_S
	Signature []byte // signature blob over H
	H         []byte // exchange hash
}

// Transcript holds the values hashed into H besides the exchange itself.
type Transcript struct {
	ClientIdent, ServerIdent     string
	ClientKexInit, ServerKexInit []byte
}

// Finish processes the server reply and computes the exchange hash.
func (c *Client) Finish(t Transcript, payload []byte) (*Reply, error) {
	r := sshwire.NewReader(payload)
	if r.Byte() != sshwire.MsgKexReply31 {
		return nil, fmt.Errorf("expected key exchange reply (31), got message %d", payload[0])
	}
	ks := r.String()
	w := &sshwire.Writer{}
	hashPrefix(w, t, ks)
	var k []byte
	switch c.m.kind {
	case kindECDH:
		qs := r.String()
		sig := r.String()
		if r.Err() != nil {
			return nil, fmt.Errorf("malformed key exchange reply: %w", r.Err())
		}
		pub, err := c.m.curve.NewPublicKey(qs)
		if err != nil {
			return nil, fmt.Errorf("invalid server ephemeral key: %w", err)
		}
		shared, err := c.ecPriv.ECDH(pub)
		if err != nil {
			return nil, fmt.Errorf("key agreement failed: %w", err)
		}
		k = shared
		w.String(c.ecPriv.PublicKey().Bytes()).String(qs).String(sshwire.MPIntBytes(k))
		return &Reply{HostKey: ks, Signature: sig, H: sum(c.m.hash, w.Bytes())}, nil
	default:
		f := r.MPInt()
		sig := r.String()
		if r.Err() != nil {
			return nil, fmt.Errorf("malformed key exchange reply: %w", r.Err())
		}
		if err := checkDHPublic(f, c.m.p); err != nil {
			return nil, err
		}
		shared := new(big.Int).Exp(f, c.x, c.m.p)
		w.MPInt(c.e).MPInt(f).MPInt(shared)
		return &Reply{HostKey: ks, Signature: sig, H: sum(c.m.hash, w.Bytes())}, nil
	}
}

func checkDHPublic(f, p *big.Int) error {
	pm1 := new(big.Int).Sub(p, big.NewInt(1))
	if f.Cmp(big.NewInt(1)) <= 0 || f.Cmp(pm1) >= 0 {
		return errors.New("invalid server Diffie-Hellman value (outside 1 < f < p-1)")
	}
	return nil
}

func hashPrefix(w *sshwire.Writer, t Transcript, ks []byte) {
	w.Str(t.ClientIdent).Str(t.ServerIdent).String(t.ClientKexInit).String(t.ServerKexInit).String(ks)
}

func sum(h crypto.Hash, b []byte) []byte {
	hh := h.New()
	hh.Write(b)
	return hh.Sum(nil)
}

// ServerExchange computes the server side of an exchange for the test
// server: it returns the server's public value (encoded as it appears in
// the reply) and the exchange hash.
func ServerExchange(name string, t Transcript, hostKey, clientInit []byte) (serverPub []byte, h []byte, err error) {
	m, ok := methods[name]
	if !ok {
		return nil, nil, fmt.Errorf("unsupported key exchange %q", name)
	}
	r := sshwire.NewReader(clientInit)
	if r.Byte() != sshwire.MsgKexInit30 {
		return nil, nil, errors.New("expected key exchange init")
	}
	w := &sshwire.Writer{}
	hashPrefix(w, t, hostKey)
	switch m.kind {
	case kindECDH:
		qc := r.String()
		if r.Err() != nil {
			return nil, nil, r.Err()
		}
		pub, err := m.curve.NewPublicKey(qc)
		if err != nil {
			return nil, nil, err
		}
		priv, err := m.curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		shared, err := priv.ECDH(pub)
		if err != nil {
			return nil, nil, err
		}
		qs := priv.PublicKey().Bytes()
		w.String(qc).String(qs).String(sshwire.MPIntBytes(shared))
		return (&sshwire.Writer{}).String(qs).Bytes(), sum(m.hash, w.Bytes()), nil
	default:
		e := r.MPInt()
		if r.Err() != nil {
			return nil, nil, r.Err()
		}
		if err := checkDHPublic(e, m.p); err != nil {
			return nil, nil, err
		}
		y, f, err := dhKeyPair(m.p)
		if err != nil {
			return nil, nil, err
		}
		shared := new(big.Int).Exp(e, y, m.p)
		w.MPInt(e).MPInt(f).MPInt(shared)
		return (&sshwire.Writer{}).MPInt(f).Bytes(), sum(m.hash, w.Bytes()), nil
	}
}
