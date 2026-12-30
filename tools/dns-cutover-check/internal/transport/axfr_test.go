package transport

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
)

// axfrServer serves one transfer made of the given answer sections.
func axfrServer(t *testing.T, rcode int, sections ...[]dnswire.RR) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		buf := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		q, err := dnswire.Unpack(buf)
		if err != nil {
			return
		}
		for _, sec := range sections {
			m := &dnswire.Msg{Header: dnswire.Header{ID: q.ID, Response: true, Authoritative: true, Rcode: rcode}, Question: q.Question, Answer: sec}
			w, _ := m.Pack()
			_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(w))), w...))
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func soa(z string) dnswire.RR {
	return dnswire.RR{Name: z, Type: dnswire.TypeSOA, Class: 1, TTL: 3600, Data: &dnswire.SOA{MName: "ns." + z, RName: "h." + z, Serial: 7}}
}

func TestAXFR(t *testing.T) {
	z := "example.test."
	a := dnswire.RR{Name: "www." + z, Type: dnswire.TypeA, Class: 1, TTL: 60, Data: &dnswire.A{Addr: netip.MustParseAddr("192.0.2.1")}}
	ns := dnswire.RR{Name: z, Type: dnswire.TypeNS, Class: 1, TTL: 60, Data: &dnswire.NS{Host: "ns." + z}}
	srv := axfrServer(t, 0, []dnswire.RR{soa(z), a}, []dnswire.RR{ns, soa(z)})
	n := &Net{Timeout: 2 * time.Second}
	rrs, err := n.AXFR(context.Background(), srv, "Example.Test", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rrs) != 3 || rrs[0].Type != dnswire.TypeSOA || rrs[2].Type != dnswire.TypeNS {
		t.Fatalf("got %v", rrs)
	}
}

func TestAXFRRefusedAndLimits(t *testing.T) {
	z := "example.test."
	n := &Net{Timeout: 2 * time.Second}
	if _, err := n.AXFR(context.Background(), axfrServer(t, dnswire.RcodeRefused, nil), z, 0); err == nil || !strings.Contains(err.Error(), "REFUSED") {
		t.Fatalf("err = %v", err)
	}
	a := dnswire.RR{Name: "www." + z, Type: dnswire.TypeA, Class: 1, TTL: 60, Data: &dnswire.A{Addr: netip.MustParseAddr("192.0.2.1")}}
	if _, err := n.AXFR(context.Background(), axfrServer(t, 0, []dnswire.RR{a}), z, 0); err == nil || !strings.Contains(err.Error(), "first record") {
		t.Fatalf("err = %v", err)
	}
	if _, err := n.AXFR(context.Background(), axfrServer(t, 0, []dnswire.RR{soa(z), a, a, a}), z, 2); err == nil || !strings.Contains(err.Error(), "more than 2") {
		t.Fatalf("err = %v", err)
	}
	// Connection closed before the closing SOA.
	if _, err := n.AXFR(context.Background(), axfrServer(t, 0, []dnswire.RR{soa(z), a}), z, 0); err == nil {
		t.Fatal("truncated transfer accepted")
	}
}
