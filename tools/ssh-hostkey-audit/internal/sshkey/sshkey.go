// Package sshkey decodes SSH public host keys and OpenSSH host
// certificates (PROTOCOL.certkeys), computes OpenSSH-compatible
// fingerprints and verifies the signatures a server makes over the key
// exchange hash.
package sshkey

import (
	"crypto"
	"crypto/dsa" //nolint:staticcheck // ssh-dss keys must still be recognised and verified to be reported.
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshwire"
)

// Key types (the name inside the public key blob).
const (
	TypeED25519   = "ssh-ed25519"
	TypeRSA       = "ssh-rsa"
	TypeDSA       = "ssh-dss"
	TypeECDSA256  = "ecdsa-sha2-nistp256"
	TypeECDSA384  = "ecdsa-sha2-nistp384"
	TypeECDSA521  = "ecdsa-sha2-nistp521"
	TypeSKED25519 = "sk-ssh-ed25519@openssh.com"
	TypeSKECDSA   = "sk-ecdsa-sha2-nistp256@openssh.com"
)

// CertSuffix is appended to a key type to name its certificate type.
const CertSuffix = "-cert-v01@openssh.com"

// Certificate types.
const (
	CertTypeUser = 1
	CertTypeHost = 2
)

// PublicKey is a decoded SSH public key.
type PublicKey struct {
	Type  string           // key type, e.g. ssh-ed25519
	Blob  []byte           // wire encoding (RFC 4253 6.6)
	Bits  int              // modulus or curve size
	Key   crypto.PublicKey // *rsa.PublicKey, ed25519.PublicKey, *ecdsa.PublicKey, *dsa.PublicKey
	Cert  *Certificate     // set when Blob is an OpenSSH certificate
	inner []byte           // for certificates: the key-specific fields re-encoded as a plain key
}

// Certificate is an OpenSSH certificate (PROTOCOL.certkeys).
type Certificate struct {
	Type            uint32
	Serial          uint64
	KeyID           string
	Principals      []string
	ValidAfter      uint64
	ValidBefore     uint64
	CriticalOptions []string
	Extensions      []string
	SignatureKey    *PublicKey
	SignatureAlgo   string
	SignatureValid  bool
	SignatureError  string
}

// ValidAfterTime and ValidBeforeTime convert the validity bounds
// (0 and 2^64-1 mean "forever").
func (c *Certificate) ValidAfterTime() time.Time { return certTime(c.ValidAfter) }

// ValidBeforeTime returns the end of validity (zero time: forever).
func (c *Certificate) ValidBeforeTime() time.Time { return certTime(c.ValidBefore) }

// Forever reports whether the certificate never expires.
func (c *Certificate) Forever() bool { return c.ValidBefore == ^uint64(0) }

func certTime(v uint64) time.Time {
	if v == 0 || v == ^uint64(0) || v > 1<<62 {
		return time.Time{}
	}
	return time.Unix(int64(v), 0).UTC()
}

// PlainBlob returns the plain public key blob (the certified key for a
// certificate).
func (k *PublicKey) PlainBlob() []byte {
	if k.Cert != nil {
		return k.inner
	}
	return k.Blob
}

// PlainType returns the plain key type (without the certificate suffix).
func (k *PublicKey) PlainType() string { return strings.TrimSuffix(k.Type, CertSuffix) }

// Fingerprint returns the OpenSSH SHA256 fingerprint of the plain key
// ("SHA256:" + unpadded base64), as printed by ssh-keygen -l.
func (k *PublicKey) Fingerprint() string { return FingerprintSHA256(k.PlainBlob()) }

// FingerprintSHA256 fingerprints a key blob.
func FingerprintSHA256(blob []byte) string {
	h := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// FingerprintMD5 returns the legacy colon-separated MD5 fingerprint.
func FingerprintMD5(blob []byte) string {
	h := md5.Sum(blob) //nolint:gosec // legacy fingerprint format, not a security function
	parts := make([]string, len(h))
	for i, b := range h {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return "MD5:" + strings.Join(parts, ":")
}

// AuthorizedLine returns "type base64" (known_hosts / authorized_keys
// encoding) of the plain key.
func (k *PublicKey) AuthorizedLine() string {
	return k.PlainType() + " " + base64.StdEncoding.EncodeToString(k.PlainBlob())
}

// Parse decodes a public key or certificate blob.
func Parse(blob []byte) (*PublicKey, error) {
	r := sshwire.NewReader(blob)
	typ := string(r.String())
	if r.Err() != nil {
		return nil, fmt.Errorf("malformed key blob: %w", r.Err())
	}
	if strings.HasSuffix(typ, CertSuffix) {
		return parseCert(typ, blob, r)
	}
	k := &PublicKey{Type: typ, Blob: append([]byte(nil), blob...)}
	if err := parseKeyFields(k, typ, r); err != nil {
		return nil, err
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("%s key blob: %d trailing bytes", typ, r.Len())
	}
	return k, nil
}

// parseKeyFields decodes the key-specific fields of a plain key or of a
// certificate.
func parseKeyFields(k *PublicKey, typ string, r *sshwire.Reader) error {
	switch typ {
	case TypeED25519:
		pk := r.String()
		if r.Err() != nil {
			return fmt.Errorf("malformed %s key: %w", typ, r.Err())
		}
		if len(pk) != ed25519.PublicKeySize {
			return fmt.Errorf("%s key of %d bytes", typ, len(pk))
		}
		k.Key, k.Bits = ed25519.PublicKey(append([]byte(nil), pk...)), 256
	case TypeRSA:
		e, n := r.MPInt(), r.MPInt()
		if r.Err() != nil {
			return fmt.Errorf("malformed %s key: %w", typ, r.Err())
		}
		if n.Sign() == 0 || e.Sign() == 0 || !e.IsInt64() || e.Int64() > 1<<31-1 || e.Int64() < 3 {
			return fmt.Errorf("%s key with invalid modulus or exponent", typ)
		}
		if n.BitLen() > 16384 {
			return fmt.Errorf("%s key of %d bits (implausible)", typ, n.BitLen())
		}
		k.Key, k.Bits = &rsa.PublicKey{N: n, E: int(e.Int64())}, n.BitLen()
	case TypeDSA:
		p, q, g, y := r.MPInt(), r.MPInt(), r.MPInt(), r.MPInt()
		if r.Err() != nil {
			return fmt.Errorf("malformed %s key: %w", typ, r.Err())
		}
		if p.BitLen() > 16384 {
			return fmt.Errorf("%s key of %d bits (implausible)", typ, p.BitLen())
		}
		k.Key = &dsa.PublicKey{Parameters: dsa.Parameters{P: p, Q: q, G: g}, Y: y}
		k.Bits = p.BitLen()
	case TypeECDSA256, TypeECDSA384, TypeECDSA521, TypeSKECDSA:
		curveName := string(r.String())
		q := r.String()
		if typ == TypeSKECDSA {
			r.String() // application
		}
		if r.Err() != nil {
			return fmt.Errorf("malformed %s key: %w", typ, r.Err())
		}
		curve, bits := curveFor(curveName)
		if curve == nil || (typ != TypeSKECDSA && "ecdsa-sha2-"+curveName != typ) {
			return fmt.Errorf("%s key with curve %q", typ, sshwire.Printable(curveName))
		}
		x, y := elliptic.Unmarshal(curve, q) //nolint:staticcheck // the uncompressed point format is what SSH uses
		if x == nil {
			return fmt.Errorf("%s key: invalid curve point", typ)
		}
		k.Key, k.Bits = &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, bits
	case TypeSKED25519:
		pk := r.String()
		r.String() // application
		if r.Err() != nil || len(pk) != ed25519.PublicKeySize {
			return fmt.Errorf("malformed %s key", typ)
		}
		k.Key, k.Bits = ed25519.PublicKey(append([]byte(nil), pk...)), 256
	default:
		return fmt.Errorf("unsupported key type %q", sshwire.Printable(typ))
	}
	return nil
}

func curveFor(name string) (elliptic.Curve, int) {
	switch name {
	case "nistp256":
		return elliptic.P256(), 256
	case "nistp384":
		return elliptic.P384(), 384
	case "nistp521":
		return elliptic.P521(), 521
	}
	return nil, 0
}

func parseCert(typ string, blob []byte, r *sshwire.Reader) (*PublicKey, error) {
	plain := strings.TrimSuffix(typ, CertSuffix)
	k := &PublicKey{Type: typ, Blob: append([]byte(nil), blob...)}
	r.String() // nonce
	start := r.Rest()
	if err := parseKeyFields(k, plain, r); err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	fields := start[:len(start)-r.Len()]
	inner := (&sshwire.Writer{}).Str(plain).Raw(fields).Bytes()
	k.inner = inner
	c := &Certificate{}
	c.Serial = r.Uint64()
	c.Type = r.Uint32()
	c.KeyID = string(r.String())
	c.Principals = stringList(r.String())
	c.ValidAfter = r.Uint64()
	c.ValidBefore = r.Uint64()
	c.CriticalOptions = optionNames(r.String())
	c.Extensions = optionNames(r.String())
	r.String() // reserved
	sigKey := r.String()
	signed := blob[:len(blob)-r.Len()]
	sig := r.String()
	if r.Err() != nil {
		return nil, fmt.Errorf("malformed certificate: %w", r.Err())
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("certificate: %d trailing bytes", r.Len())
	}
	ca, err := Parse(sigKey)
	if err != nil {
		return nil, fmt.Errorf("certificate signature key: %w", err)
	}
	if ca.Cert != nil {
		return nil, errors.New("certificate signed by a certificate")
	}
	c.SignatureKey = ca
	c.SignatureAlgo = SignatureAlgo(sig)
	if err := Verify(ca, c.SignatureAlgo, signed, sig); err != nil {
		c.SignatureError = err.Error()
	} else {
		c.SignatureValid = true
	}
	k.Cert = c
	return k, nil
}

func stringList(b []byte) []string {
	var out []string
	r := sshwire.NewReader(b)
	for r.Len() > 0 {
		s := r.String()
		if r.Err() != nil {
			break
		}
		out = append(out, sshwire.Printable(string(s)))
	}
	return out
}

func optionNames(b []byte) []string {
	var out []string
	r := sshwire.NewReader(b)
	for r.Len() > 0 {
		name := r.String()
		r.String()
		if r.Err() != nil {
			break
		}
		out = append(out, sshwire.Printable(string(name)))
	}
	return out
}

// SignatureAlgo returns the algorithm name inside a signature blob.
func SignatureAlgo(sig []byte) string {
	r := sshwire.NewReader(sig)
	return string(r.String())
}

// SigAlgoMatchesKey reports whether a signature algorithm is valid for a
// key type (RFC 8332: rsa-sha2-* signatures use ssh-rsa keys).
func SigAlgoMatchesKey(sigAlgo, keyType string) bool {
	switch keyType {
	case TypeRSA:
		return sigAlgo == "ssh-rsa" || sigAlgo == "rsa-sha2-256" || sigAlgo == "rsa-sha2-512"
	default:
		return sigAlgo == keyType
	}
}

// Verify checks a signature blob (string algo, string sig) made by key
// over data.
func Verify(key *PublicKey, wantAlgo string, data, sigBlob []byte) error {
	r := sshwire.NewReader(sigBlob)
	algo := string(r.String())
	sig := r.String()
	if r.Err() != nil {
		return fmt.Errorf("malformed signature: %w", r.Err())
	}
	if wantAlgo != "" && algo != wantAlgo {
		return fmt.Errorf("signature algorithm %q, expected %q", sshwire.Printable(algo), wantAlgo)
	}
	if !SigAlgoMatchesKey(algo, key.PlainType()) {
		return fmt.Errorf("signature algorithm %q does not match a %s key", sshwire.Printable(algo), key.PlainType())
	}
	switch pk := key.Key.(type) {
	case ed25519.PublicKey:
		if key.PlainType() != TypeED25519 {
			return fmt.Errorf("verification of %s signatures is not supported", key.PlainType())
		}
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pk, data, sig) {
			return errors.New("invalid ed25519 signature")
		}
		return nil
	case *rsa.PublicKey:
		var h crypto.Hash
		switch algo {
		case "ssh-rsa":
			h = crypto.SHA1
		case "rsa-sha2-256":
			h = crypto.SHA256
		default:
			h = crypto.SHA512
		}
		if err := rsa.VerifyPKCS1v15(pk, h, digest(h, data), sig); err != nil {
			return fmt.Errorf("invalid %s signature", algo)
		}
		return nil
	case *ecdsa.PublicKey:
		if strings.HasPrefix(key.PlainType(), "sk-") {
			return fmt.Errorf("verification of %s signatures is not supported", key.PlainType())
		}
		sr := sshwire.NewReader(sig)
		rr, ss := sr.MPInt(), sr.MPInt()
		if sr.Err() != nil {
			return fmt.Errorf("malformed ECDSA signature: %w", sr.Err())
		}
		var h crypto.Hash
		switch pk.Curve.Params().BitSize {
		case 256:
			h = crypto.SHA256
		case 384:
			h = crypto.SHA384
		default:
			h = crypto.SHA512
		}
		if !ecdsa.Verify(pk, digest(h, data), rr, ss) {
			return errors.New("invalid ECDSA signature")
		}
		return nil
	case *dsa.PublicKey:
		if len(sig) != 40 {
			return fmt.Errorf("DSA signature of %d bytes", len(sig))
		}
		rr, ss := new(big.Int).SetBytes(sig[:20]), new(big.Int).SetBytes(sig[20:])
		if !dsa.Verify(pk, digest(crypto.SHA1, data), rr, ss) { //nolint:staticcheck // see import
			return errors.New("invalid DSA signature")
		}
		return nil
	}
	return fmt.Errorf("verification of %s signatures is not supported", key.PlainType())
}

func digest(h crypto.Hash, data []byte) []byte {
	switch h {
	case crypto.SHA1:
		s := sha1.Sum(data) //nolint:gosec // ssh-rsa and ssh-dss are defined with SHA-1
		return s[:]
	case crypto.SHA256:
		s := sha256.Sum256(data)
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(data)
		return s[:]
	default:
		s := sha512.Sum512(data)
		return s[:]
	}
}

// KeyTypeForHostKeyAlgo maps a host key algorithm (as listed in KEXINIT)
// to the key type found in the blob, and reports whether it is a
// certificate algorithm.
func KeyTypeForHostKeyAlgo(algo string) (keyType string, cert bool) {
	base, isCert := strings.CutSuffix(algo, CertSuffix)
	switch base {
	case "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa":
		base = TypeRSA
	}
	if isCert {
		return base + CertSuffix, true
	}
	return base, false
}

// SigAlgoForHostKeyAlgo returns the signature algorithm a server must use
// over the exchange hash for a negotiated host key algorithm.
func SigAlgoForHostKeyAlgo(algo string) string {
	base := strings.TrimSuffix(algo, CertSuffix)
	return base
}

// Marshal encodes a Go public key as an SSH public key blob (used by the
// test server and the lab).
func Marshal(pub crypto.PublicKey) ([]byte, error) {
	w := &sshwire.Writer{}
	switch k := pub.(type) {
	case ed25519.PublicKey:
		w.Str(TypeED25519).String(k)
	case *rsa.PublicKey:
		w.Str(TypeRSA).MPInt(big.NewInt(int64(k.E))).MPInt(k.N)
	case *ecdsa.PublicKey:
		name := map[int]string{256: "nistp256", 384: "nistp384", 521: "nistp521"}[k.Curve.Params().BitSize]
		if name == "" {
			return nil, errors.New("unsupported curve")
		}
		w.Str("ecdsa-sha2-" + name).Str(name).String(elliptic.Marshal(k.Curve, k.X, k.Y)) //nolint:staticcheck // SSH point format
	case *dsa.PublicKey:
		w.Str(TypeDSA).MPInt(k.P).MPInt(k.Q).MPInt(k.G).MPInt(k.Y)
	default:
		return nil, fmt.Errorf("unsupported key %T", pub)
	}
	return w.Bytes(), nil
}
