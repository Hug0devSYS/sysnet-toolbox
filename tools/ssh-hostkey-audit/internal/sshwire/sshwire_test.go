package sshwire

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"math/big"
	"reflect"
	"strings"
	"testing"
)

func TestPacketRoundTrip(t *testing.T) {
	for n := 0; n < 40; n++ {
		payload := bytes.Repeat([]byte{byte(n)}, n+1)
		var buf bytes.Buffer
		if err := WritePacket(&buf, payload); err != nil {
			t.Fatal(err)
		}
		raw := buf.Bytes()
		if len(raw)%8 != 0 {
			t.Fatalf("payload %d: packet length %d not a multiple of 8", n, len(raw))
		}
		if raw[4] < 4 {
			t.Fatalf("payload %d: padding %d < 4", n, raw[4])
		}
		got, err := ReadPacket(&buf)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("payload %d: got %v, %v", n, got, err)
		}
	}
}

func TestReadPacketRejectsBadFraming(t *testing.T) {
	mk := func(plen uint32, pad byte, body int) []byte {
		b := binary.BigEndian.AppendUint32(nil, plen)
		b = append(b, pad)
		return append(b, make([]byte, body)...)
	}
	cases := map[string][]byte{
		"too long":       mk(MaxPacket+1, 4, 0),
		"too short":      mk(4, 4, 0),
		"padding < 4":    mk(12, 3, 11),
		"padding >= len": mk(12, 12, 11),
		"truncated":      mk(100, 4, 10),
	}
	for name, raw := range cases {
		if _, err := ReadPacket(bytes.NewReader(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadIdent(t *testing.T) {
	in := "Welcome\r\nAuthorized use only\nSSH-2.0-OpenSSH_9.6 Ubuntu\r\nrest"
	id, pre, err := ReadIdent(bufio.NewReader(strings.NewReader(in)))
	if err != nil || id != "SSH-2.0-OpenSSH_9.6 Ubuntu" || len(pre) != 2 {
		t.Fatalf("got %q %q %v", id, pre, err)
	}
	proto, sw, comments, err := ParseIdent(id)
	if err != nil || proto != "2.0" || sw != "OpenSSH_9.6" || comments != "Ubuntu" {
		t.Fatalf("parse: %q %q %q %v", proto, sw, comments, err)
	}
	for name, in := range map[string]string{
		"http":        strings.Repeat("HTTP/1.1 400 Bad Request\r\n", MaxBannerLines+2),
		"long line":   strings.Repeat("x", MaxLine+10) + "\n",
		"nul":         "abc\x00def\n",
		"empty":       "",
		"long ident":  "SSH-2.0-" + strings.Repeat("a", 300) + "\r\n",
		"no newline":  "SSH-2.0-x",
		"bad ident":   "SSH-\r\n",
		"no software": "SSH-2.0\r\n",
	} {
		id, _, err := ReadIdent(bufio.NewReader(strings.NewReader(in)))
		if err == nil {
			_, _, _, err = ParseIdent(id)
		}
		if err == nil {
			t.Errorf("%s: accepted %q", name, id)
		}
	}
}

func TestKexInitRoundTrip(t *testing.T) {
	k := &KexInit{
		KexAlgos: []string{"curve25519-sha256", "kex-strict-s-v00@openssh.com"}, HostKeyAlgos: []string{"ssh-ed25519"},
		CiphersClientServer: []string{"aes128-ctr"}, CiphersServerClient: []string{"aes256-ctr"},
		MACsClientServer: []string{"hmac-sha2-256"}, MACsServerClient: []string{"hmac-sha2-512"},
		CompressionClientServer: []string{"none"}, CompressionServerClient: []string{"none", "zlib"},
		FirstKexFollows: true, Reserved: 7,
	}
	k.Cookie[3] = 9
	got, err := ParseKexInit(k.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, k) {
		t.Fatalf("round trip:\n%+v\n%+v", got, k)
	}
	raw := k.Marshal()
	for i := 1; i < len(raw); i++ {
		if _, err := ParseKexInit(raw[:i]); err == nil && i < len(raw)-5 {
			t.Fatalf("truncated at %d accepted", i)
		}
	}
	if _, err := ParseKexInit([]byte{21}); err == nil {
		t.Fatal("wrong message accepted")
	}
}

func TestMPInt(t *testing.T) {
	cases := map[string][]byte{
		"\x00\x00\x01": {1},
		"\x80":         {0, 0x80},
		"":             {},
		"\x00":         {},
		"\x7f\xff":     {0x7f, 0xff},
	}
	for in, want := range cases {
		if got := MPIntBytes([]byte(in)); !bytes.Equal(got, want) {
			t.Errorf("MPIntBytes(%x) = %x, want %x", in, got, want)
		}
	}
	w := &Writer{}
	v, _ := new(big.Int).SetString("deadbeef00", 16)
	w.MPInt(v)
	r := NewReader(w.Bytes())
	if got := r.MPInt(); got.Cmp(v) != 0 || r.Err() != nil {
		t.Fatalf("mpint round trip: %v %v", got, r.Err())
	}
	r = NewReader((&Writer{}).String([]byte{0x80, 1}).Bytes())
	if r.MPInt(); r.Err() == nil {
		t.Fatal("negative mpint accepted")
	}
}

func TestReaderBounds(t *testing.T) {
	r := NewReader([]byte{0, 0, 0, 9, 'a'})
	if r.String(); r.Err() == nil {
		t.Fatal("string past the end accepted")
	}
	r = NewReader([]byte{0xff, 0xff, 0xff, 0xff})
	if r.String(); r.Err() == nil {
		t.Fatal("huge string accepted")
	}
}

func TestNegotiateAndPrintable(t *testing.T) {
	if got := Negotiate([]string{"a", "b", "c"}, []string{"c", "b"}); got != "b" {
		t.Fatalf("Negotiate = %q", got)
	}
	if got := Negotiate([]string{"a"}, []string{"b"}); got != "" {
		t.Fatalf("Negotiate = %q", got)
	}
	if got := Printable("OK\x1b[31mredé"); got != "OK?[31mred?" {
		t.Fatalf("Printable = %q", got)
	}
	if got := DisconnectReason(Disconnect("bye\x07")); got != "disconnect code 11: bye?" {
		t.Fatalf("DisconnectReason = %q", got)
	}
}
