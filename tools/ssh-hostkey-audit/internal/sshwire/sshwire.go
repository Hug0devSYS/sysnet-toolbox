// Package sshwire implements the parts of the SSH transport layer
// (RFC 4253) that are exchanged in clear text before the first NEWKEYS:
// the identification string, the unencrypted binary packet framing, the
// SSH data types of RFC 4251 section 5 and the KEXINIT message.
//
// Nothing here ever handles encrypted traffic: ssh-hostkey-audit stops
// every connection after the server's key exchange reply.
package sshwire

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
)

// Message numbers used before NEWKEYS.
const (
	MsgDisconnect = 1
	MsgIgnore     = 2
	MsgUnimpl     = 3
	MsgDebug      = 4
	MsgKexInit    = 20
	MsgNewKeys    = 21
	// MsgKexInit30 is SSH_MSG_KEXDH_INIT / KEX_ECDH_INIT (30) and
	// MsgKexReply31 the matching reply (31).
	MsgKexInit30  = 30
	MsgKexReply31 = 31
)

// Limits protecting the scanner against hostile or broken servers.
const (
	// MaxPacket is the largest packet accepted (RFC 4253 6.1 requires
	// support for 35000 bytes; KEXINIT and KEX replies are far smaller,
	// but post-quantum replies and certificate chains can reach ~3 KiB).
	MaxPacket = 64 * 1024
	// MaxBannerLines is the number of lines accepted before the
	// identification string (RFC 4253 4.2 allows other lines first).
	MaxBannerLines = 32
	// MaxLine is the maximum length of one pre-identification line.
	MaxLine = 1024
)

// ErrShort is returned when a field runs past the end of a buffer.
var ErrShort = errors.New("sshwire: truncated data")

// Reader decodes SSH data types from a byte slice.
type Reader struct {
	b   []byte
	err error
}

// NewReader returns a reader over b.
func NewReader(b []byte) *Reader { return &Reader{b: b} }

// Err returns the first decoding error.
func (r *Reader) Err() error { return r.err }

// Len returns the number of unread bytes.
func (r *Reader) Len() int { return len(r.b) }

// Rest returns the unread bytes.
func (r *Reader) Rest() []byte { return r.b }

func (r *Reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.b) {
		r.err = ErrShort
		return nil
	}
	v := r.b[:n:n]
	r.b = r.b[n:]
	return v
}

// Byte reads one byte.
func (r *Reader) Byte() byte {
	v := r.take(1)
	if v == nil {
		return 0
	}
	return v[0]
}

// Bool reads a boolean.
func (r *Reader) Bool() bool { return r.Byte() != 0 }

// Uint32 reads a big-endian uint32.
func (r *Reader) Uint32() uint32 {
	v := r.take(4)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint32(v)
}

// Uint64 reads a big-endian uint64.
func (r *Reader) Uint64() uint64 {
	v := r.take(8)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint64(v)
}

// String reads a length-prefixed byte string.
func (r *Reader) String() []byte {
	n := r.Uint32()
	if r.err != nil {
		return nil
	}
	if uint64(n) > uint64(len(r.b)) {
		r.err = ErrShort
		return nil
	}
	return r.take(int(n))
}

// NameList reads a comma-separated name-list.
func (r *Reader) NameList() []string {
	s := r.String()
	if r.err != nil || len(s) == 0 {
		return nil
	}
	return strings.Split(string(s), ",")
}

// MPInt reads a multiple precision integer (two's complement).
func (r *Reader) MPInt() *big.Int {
	s := r.String()
	if r.err != nil {
		return nil
	}
	v := new(big.Int).SetBytes(s)
	if len(s) > 0 && s[0]&0x80 != 0 {
		// Negative numbers never occur in the key exchange; reject them
		// rather than silently mis-decoding.
		r.err = errors.New("sshwire: negative mpint")
		return nil
	}
	return v
}

// Writer encodes SSH data types.
type Writer struct{ b []byte }

// Bytes returns the encoded data.
func (w *Writer) Bytes() []byte { return w.b }

// Byte appends a byte.
func (w *Writer) Byte(v byte) *Writer { w.b = append(w.b, v); return w }

// Bool appends a boolean.
func (w *Writer) Bool(v bool) *Writer {
	if v {
		return w.Byte(1)
	}
	return w.Byte(0)
}

// Uint32 appends a big-endian uint32.
func (w *Writer) Uint32(v uint32) *Writer { w.b = binary.BigEndian.AppendUint32(w.b, v); return w }

// Uint64 appends a big-endian uint64.
func (w *Writer) Uint64(v uint64) *Writer { w.b = binary.BigEndian.AppendUint64(w.b, v); return w }

// String appends a length-prefixed byte string.
func (w *Writer) String(v []byte) *Writer {
	w.Uint32(uint32(len(v)))
	w.b = append(w.b, v...)
	return w
}

// Str appends a length-prefixed Go string.
func (w *Writer) Str(v string) *Writer { return w.String([]byte(v)) }

// NameList appends a name-list.
func (w *Writer) NameList(v []string) *Writer { return w.Str(strings.Join(v, ",")) }

// MPInt appends a non-negative multiple precision integer.
func (w *Writer) MPInt(v *big.Int) *Writer { return w.String(MPIntBytes(v.Bytes())) }

// Raw appends bytes without a length prefix.
func (w *Writer) Raw(v []byte) *Writer { w.b = append(w.b, v...); return w }

// MPIntBytes converts an unsigned big-endian magnitude to the body of an
// mpint: leading zero bytes removed, one zero byte added when the high bit
// is set (RFC 4251 section 5).
func MPIntBytes(mag []byte) []byte {
	for len(mag) > 0 && mag[0] == 0 {
		mag = mag[1:]
	}
	if len(mag) > 0 && mag[0]&0x80 != 0 {
		return append([]byte{0}, mag...)
	}
	return append([]byte(nil), mag...)
}

// ReadIdent reads the peer's identification string. Lines sent before it
// are returned as preamble (servers may send them; clients may not).
// The returned identification has its CR LF removed.
func ReadIdent(br *bufio.Reader) (ident string, preamble []string, err error) {
	for i := 0; i <= MaxBannerLines; i++ {
		line, err := readLine(br)
		if err != nil {
			if errors.Is(err, io.EOF) && i == 0 && line == "" {
				return "", preamble, errors.New("connection closed before the SSH identification string")
			}
			return "", preamble, err
		}
		if strings.HasPrefix(line, "SSH-") {
			if len(line) > 255 {
				return "", preamble, fmt.Errorf("identification string longer than 255 bytes")
			}
			return line, preamble, nil
		}
		preamble = append(preamble, line)
	}
	return "", preamble, fmt.Errorf("no SSH identification string in the first %d lines (not an SSH server?)", MaxBannerLines)
}

func readLine(br *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		c, err := br.ReadByte()
		if err != nil {
			return sb.String(), err
		}
		if c == '\n' {
			return strings.TrimSuffix(sb.String(), "\r"), nil
		}
		if sb.Len() >= MaxLine {
			return "", fmt.Errorf("line longer than %d bytes before the SSH identification string (not an SSH server?)", MaxLine)
		}
		if c == 0 {
			return "", errors.New("NUL byte before the SSH identification string (not an SSH server?)")
		}
		sb.WriteByte(c)
	}
}

// ParseIdent splits "SSH-protoversion-softwareversion SP comments".
func ParseIdent(ident string) (proto, software, comments string, err error) {
	rest, ok := strings.CutPrefix(ident, "SSH-")
	if !ok {
		return "", "", "", fmt.Errorf("identification %q does not start with SSH-", ident)
	}
	proto, rest, ok = strings.Cut(rest, "-")
	if !ok || proto == "" {
		return "", "", "", fmt.Errorf("malformed identification %q", ident)
	}
	software, comments, _ = strings.Cut(rest, " ")
	return proto, software, comments, nil
}

// ReadPacket reads one unencrypted binary packet and returns its payload.
func ReadPacket(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	padLen := uint32(hdr[4])
	if plen < 5 || plen > MaxPacket {
		return nil, fmt.Errorf("invalid packet length %d", plen)
	}
	if padLen < 4 || padLen >= plen {
		return nil, fmt.Errorf("invalid padding length %d for packet length %d", padLen, plen)
	}
	body := make([]byte, plen-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body[:len(body)-int(padLen)], nil
}

// WritePacket frames payload as an unencrypted binary packet (block size
// 8, random padding of at least 4 bytes).
func WritePacket(w io.Writer, payload []byte) error {
	padLen := 8 - (5+len(payload))%8
	if padLen < 4 {
		padLen += 8
	}
	pkt := make([]byte, 5+len(payload)+padLen)
	binary.BigEndian.PutUint32(pkt, uint32(1+len(payload)+padLen))
	pkt[4] = byte(padLen)
	copy(pkt[5:], payload)
	if _, err := rand.Read(pkt[5+len(payload):]); err != nil {
		return err
	}
	_, err := w.Write(pkt)
	return err
}

// KexInit is the SSH_MSG_KEXINIT message (RFC 4253 7.1).
type KexInit struct {
	Cookie                  [16]byte
	KexAlgos                []string
	HostKeyAlgos            []string
	CiphersClientServer     []string
	CiphersServerClient     []string
	MACsClientServer        []string
	MACsServerClient        []string
	CompressionClientServer []string
	CompressionServerClient []string
	LanguagesClientServer   []string
	LanguagesServerClient   []string
	FirstKexFollows         bool
	Reserved                uint32
}

// ParseKexInit decodes a KEXINIT payload (message number included).
func ParseKexInit(p []byte) (*KexInit, error) {
	r := NewReader(p)
	if r.Byte() != MsgKexInit {
		return nil, fmt.Errorf("expected KEXINIT, got message %d", p[0])
	}
	k := &KexInit{}
	copy(k.Cookie[:], r.take(16))
	k.KexAlgos = r.NameList()
	k.HostKeyAlgos = r.NameList()
	k.CiphersClientServer = r.NameList()
	k.CiphersServerClient = r.NameList()
	k.MACsClientServer = r.NameList()
	k.MACsServerClient = r.NameList()
	k.CompressionClientServer = r.NameList()
	k.CompressionServerClient = r.NameList()
	k.LanguagesClientServer = r.NameList()
	k.LanguagesServerClient = r.NameList()
	k.FirstKexFollows = r.Bool()
	k.Reserved = r.Uint32()
	if err := r.Err(); err != nil {
		return nil, fmt.Errorf("malformed KEXINIT: %w", err)
	}
	return k, nil
}

// Marshal encodes the KEXINIT payload.
func (k *KexInit) Marshal() []byte {
	w := &Writer{}
	w.Byte(MsgKexInit).Raw(k.Cookie[:])
	for _, l := range [][]string{
		k.KexAlgos, k.HostKeyAlgos,
		k.CiphersClientServer, k.CiphersServerClient,
		k.MACsClientServer, k.MACsServerClient,
		k.CompressionClientServer, k.CompressionServerClient,
		k.LanguagesClientServer, k.LanguagesServerClient,
	} {
		w.NameList(l)
	}
	w.Bool(k.FirstKexFollows).Uint32(k.Reserved)
	return w.Bytes()
}

// Negotiate returns the first algorithm of the client's list that the
// server also supports (RFC 4253 7.1), or "".
func Negotiate(client, server []string) string {
	for _, c := range client {
		for _, s := range server {
			if c == s {
				return c
			}
		}
	}
	return ""
}

// DisconnectReason decodes an SSH_MSG_DISCONNECT payload.
func DisconnectReason(p []byte) string {
	r := NewReader(p)
	r.Byte()
	code := r.Uint32()
	desc := r.String()
	if r.Err() != nil {
		return "disconnect (malformed message)"
	}
	return fmt.Sprintf("disconnect code %d: %s", code, Printable(string(desc)))
}

// Disconnect builds an SSH_MSG_DISCONNECT payload (reason 11, "by
// application").
func Disconnect(desc string) []byte {
	w := &Writer{}
	w.Byte(MsgDisconnect).Uint32(11).Str(desc).Str("")
	return w.Bytes()
}

// Printable replaces control and non-ASCII characters with '?' so that
// strings sent by a server cannot inject terminal escape sequences into
// reports.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f {
			return '?'
		}
		return r
	}, s)
}
