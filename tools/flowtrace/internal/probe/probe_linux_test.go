//go:build linux

package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// closedUDPPort returns a local UDP port with nothing listening on it.
func closedUDPPort(t *testing.T, addr string) int {
	t.Helper()
	c, err := net.ListenPacket("udp", net.JoinHostPort(addr, "0"))
	if err != nil {
		t.Skipf("cannot bind %s: %v", addr, err)
	}
	p := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	return p
}

func TestLoopbackUDP(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	nw, err := New(lo, MethodUDP, closedUDPPort(t, "127.0.0.1"), 0)
	if err != nil {
		t.Fatal(err)
	}
	a, err := nw.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := nw.Open(1)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if a.Key() == 0 || a.Key() == b.Key() {
		t.Fatalf("flows must have distinct source ports: %d %d", a.Key(), b.Key())
	}
	for ttl := 1; ttl <= 3; ttl++ {
		r, err := a.Probe(context.Background(), ttl, nw.MinSize(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if r.Outcome != Reply || r.TTL != ttl || !SameAddr(r.From, lo) {
			t.Fatalf("ttl %d: %+v", ttl, r)
		}
	}
	// Large probe on loopback (MTU 65536) and a too-large one.
	r, err := a.Probe(context.Background(), 0, 1500, 2*time.Second)
	if err != nil || r.Outcome != Reply {
		t.Fatalf("1500-byte probe: %+v %v", r, err)
	}
	if _, err := a.Probe(context.Background(), 0, 10, time.Second); err == nil {
		t.Fatal("size below minimum must fail")
	}
	if _, err := a.Probe(context.Background(), 300, 60, time.Second); err == nil {
		t.Fatal("TTL above 255 must fail")
	}
}

func TestLoopbackUDPOpenPort(t *testing.T) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer c.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteTo(buf[:n], from)
		}
	}()
	nw, err := New(netip.MustParseAddr("127.0.0.1"), MethodUDP, c.LocalAddr().(*net.UDPAddr).Port, 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := nw.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := f.Probe(context.Background(), 1, 60, 2*time.Second)
	if err != nil || r.Outcome != Reply || r.Detail != "UDP answer from target" {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestSourcePortBase(t *testing.T) {
	port := closedUDPPort(t, "127.0.0.1")
	base := closedUDPPort(t, "127.0.0.1")
	if base > 65000 {
		base = 40000
	}
	nw, err := New(netip.MustParseAddr("127.0.0.1"), MethodUDP, port, base)
	if err != nil {
		t.Fatal(err)
	}
	f, err := nw.Open(2)
	if err != nil {
		t.Skipf("port %d busy: %v", base+2, err)
	}
	defer f.Close()
	if f.Key() != base+2 || f.Label() == "" {
		t.Fatalf("key %d, want %d", f.Key(), base+2)
	}
	if _, err := nw.Open(70000); err == nil {
		t.Fatal("source port above 65535 must fail")
	}
}

func TestTimeoutAndCancel(t *testing.T) {
	// 192.0.2.0/24 (TEST-NET-1) is normally unrouted: either a local error
	// or silence, never a panic or a hang past the deadline.
	nw, err := New(netip.MustParseAddr("192.0.2.123"), MethodUDP, 33434, 0)
	if err != nil {
		t.Skip(err)
	}
	f, err := nw.Open(0)
	if err != nil {
		t.Skipf("no route: %v", err)
	}
	defer f.Close()
	start := time.Now()
	r, err := f.Probe(context.Background(), 1, 60, 200*time.Millisecond)
	if err == nil && r.Outcome == Timeout && time.Since(start) > 2*time.Second {
		t.Fatalf("timeout overran: %s", time.Since(start))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.Probe(ctx, 1, 60, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: %v", err)
	}
}

func TestLoopbackICMP(t *testing.T) {
	nw, err := New(netip.MustParseAddr("127.0.0.1"), MethodICMP, 0, 0)
	if errors.Is(err, ErrPermission) {
		t.Skip("unprivileged ICMP sockets disabled (net.ipv4.ping_group_range)")
	}
	if err != nil {
		t.Fatal(err)
	}
	f, err := nw.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := 0; i < 3; i++ {
		r, err := f.Probe(context.Background(), 2, nw.MinSize()+i*100, 2*time.Second)
		if err != nil || r.Outcome != Reply || r.Detail != "echo reply" {
			t.Fatalf("probe %d: %+v %v", i, r, err)
		}
	}
}

func TestLoopbackIPv6(t *testing.T) {
	lo := netip.MustParseAddr("::1")
	c, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	nw, err := New(lo, MethodUDP, port, 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := nw.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := f.Probe(context.Background(), 1, nw.MinSize(), 2*time.Second)
	if err != nil || r.Outcome != Reply {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestLookupRouteLoopback(t *testing.T) {
	r, err := LookupRoute(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Local != netip.MustParseAddr("127.0.0.1") || r.IfMTU == 0 {
		t.Fatalf("%+v", r)
	}
}
