package probe

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func extErr(errno uint32, origin, typ, code uint8, info uint32, off netip.Addr) []byte {
	b := make([]byte, sizeofExtErr)
	ne := binary.NativeEndian
	ne.PutUint32(b[0:], errno)
	b[4], b[5], b[6] = origin, typ, code
	ne.PutUint32(b[8:], info)
	if off.Is4() {
		sa := make([]byte, 16)
		ne.PutUint16(sa, afInet)
		a := off.As4()
		copy(sa[4:], a[:])
		b = append(b, sa...)
	} else if off.IsValid() {
		sa := make([]byte, 28)
		ne.PutUint16(sa, afInet6)
		a := off.As16()
		copy(sa[8:], a[:])
		b = append(b, sa...)
	}
	return b
}

func TestParseAndClassify(t *testing.T) {
	tgt := netip.MustParseAddr("192.0.2.1")
	hop := netip.MustParseAddr("10.0.0.1")
	tgt6 := netip.MustParseAddr("2001:db8::1")
	hop6 := netip.MustParseAddr("2001:db8:ff::1")
	cases := []struct {
		name   string
		b      []byte
		target netip.Addr
		m      Method
		want   Outcome
		mtu    int
		from   netip.Addr
	}{
		{"time exceeded", extErr(113, OriginICMP, 11, 0, 0, hop), tgt, MethodUDP, TimeExceeded, 0, hop},
		{"port unreachable from target", extErr(111, OriginICMP, 3, 3, 0, tgt), tgt, MethodUDP, Reply, 0, tgt},
		{"port unreachable from a router", extErr(111, OriginICMP, 3, 3, 0, hop), tgt, MethodUDP, Unreachable, 0, hop},
		{"port unreachable to ICMP probe", extErr(111, OriginICMP, 3, 3, 0, tgt), tgt, MethodICMP, Unreachable, 0, tgt},
		{"frag needed", extErr(90, OriginICMP, 3, 4, 1400, hop), tgt, MethodUDP, TooBig, 1400, hop},
		{"admin prohibited", extErr(113, OriginICMP, 3, 13, 0, hop), tgt, MethodUDP, Unreachable, 0, hop},
		{"reassembly timeout is not a hop", extErr(113, OriginICMP, 11, 1, 0, hop), tgt, MethodUDP, Unreachable, 0, hop},
		{"local EMSGSIZE", extErr(90, OriginLocal, 0, 0, 1280, netip.Addr{}), tgt, MethodUDP, LocalTooBig, 1280, netip.Addr{}},
		{"v6 time exceeded", extErr(113, OriginICMP6, 3, 0, 0, hop6), tgt6, MethodUDP, TimeExceeded, 0, hop6},
		{"v6 packet too big", extErr(90, OriginICMP6, 2, 0, 1280, hop6), tgt6, MethodUDP, TooBig, 1280, hop6},
		{"v6 port unreachable", extErr(111, OriginICMP6, 1, 4, 0, tgt6), tgt6, MethodUDP, Reply, 0, tgt6},
		{"v6 admin prohibited", extErr(13, OriginICMP6, 1, 1, 0, hop6), tgt6, MethodUDP, Unreachable, 0, hop6},
	}
	for _, c := range cases {
		e, err := ParseExtErr(c.b)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		r := Classify(e, c.target, c.m, 7, 60)
		if r.Outcome != c.want || r.MTU != c.mtu || r.From != c.from || r.TTL != 7 || r.Size != 60 {
			t.Errorf("%s: got %+v", c.name, r)
		}
		if r.Detail == "" {
			t.Errorf("%s: empty detail", c.name)
		}
	}
	if _, err := ParseExtErr(make([]byte, 8)); err == nil {
		t.Fatal("short buffer must fail")
	}
}

func TestEchoRequestConstantChecksum(t *testing.T) {
	var key uint32 = 0xdeadbeef
	for _, v6 := range []bool{false, true} {
		for _, l := range []int{18, 19, 40, 1472, 1473} {
			for seq := uint32(1); seq < 300; seq += 37 {
				b := EchoRequest(v6, l, uint16(seq), Nonce(key, seq))
				if len(b) != l {
					t.Fatalf("len %d", len(b))
				}
				if s := EchoVarSum(b, v6); s != 0xffff {
					t.Fatalf("v6=%v len=%d seq=%d: varying sum %#04x, want 0xffff", v6, l, seq, s)
				}
				if binary.BigEndian.Uint16(b[6:]) != uint16(seq) {
					t.Fatal("sequence not set")
				}
			}
		}
	}
	if EchoRequest(false, 20, 1, Nonce(1, 1))[0] != 8 || EchoRequest(true, 20, 1, Nonce(1, 1))[0] != 128 {
		t.Fatal("echo request type")
	}
}

func TestQuoteMatches(t *testing.T) {
	n := Nonce(42, 7)
	if !QuoteMatches(MethodUDP, n[:], 7, n) || !QuoteMatches(MethodUDP, nil, 7, n) || !QuoteMatches(MethodUDP, n[:3], 7, n) {
		t.Fatal("UDP quotes (full, empty, truncated) must match")
	}
	o := Nonce(42, 8)
	if QuoteMatches(MethodUDP, o[:], 7, n) {
		t.Fatal("other nonce must not match")
	}
	pkt := EchoRequest(false, 30, 7, n)
	if !QuoteMatches(MethodICMP, pkt, 7, n) || !QuoteMatches(MethodICMP, pkt[:8], 7, n) {
		t.Fatal("ICMP quote must match")
	}
	if QuoteMatches(MethodICMP, pkt, 8, n) {
		t.Fatal("other sequence must not match")
	}
}

func TestMinSizeAndOutcomeText(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	if MinSize(v4, MethodUDP) != 36 || MinSize(v6, MethodUDP) != 56 || MinSize(v4, MethodICMP) != 38 {
		t.Fatal("min sizes")
	}
	if IPHeader(netip.MustParseAddr("::ffff:192.0.2.1")) != IPv4Header {
		t.Fatal("mapped address is IPv4")
	}
	for o := Reply; o <= Timeout; o++ {
		b, _ := o.MarshalText()
		var back Outcome
		if err := back.UnmarshalText(b); err != nil || back != o {
			t.Fatalf("%v round trip", o)
		}
	}
	var bad Outcome
	if bad.UnmarshalText([]byte("nope")) == nil {
		t.Fatal("unknown outcome must fail")
	}
}
