package resolver

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
)

// scripted answers queries with a function per server.
type scripted struct {
	mu    sync.Mutex
	h     map[netip.AddrPort]func(q *dnswire.Msg) (*dnswire.Msg, error)
	calls []string
}

func (s *scripted) Exchange(_ context.Context, srv netip.AddrPort, q *dnswire.Msg) (*dnswire.Msg, time.Duration, error) {
	s.mu.Lock()
	s.calls = append(s.calls, srv.String()+" "+q.Question[0].Name+" "+q.Question[0].Type.String())
	h := s.h[srv]
	s.mu.Unlock()
	if !q.RecursionDesired || q.EDNS == nil || !q.EDNS.DO {
		return nil, 0, errors.New("query without RD or DO")
	}
	r, err := h(q)
	return r, time.Millisecond, err
}

func reply(q *dnswire.Msg, rcode int, ad bool, answers ...dnswire.RR) *dnswire.Msg {
	return &dnswire.Msg{Header: dnswire.Header{ID: q.ID, Response: true, RecursionAvailable: true, AuthenticData: ad, Rcode: rcode},
		Question: q.Question, Answer: answers}
}

var (
	s1 = netip.MustParseAddrPort("192.0.2.53:53")
	s2 = netip.MustParseAddrPort("[2001:db8::53]:53")
)

func TestStubFallbackAndCNAME(t *testing.T) {
	x := &scripted{h: map[netip.AddrPort]func(*dnswire.Msg) (*dnswire.Msg, error){
		s1: func(q *dnswire.Msg) (*dnswire.Msg, error) { return reply(q, dnswire.RcodeServFail, false), nil },
		s2: func(q *dnswire.Msg) (*dnswire.Msg, error) {
			return reply(q, dnswire.RcodeSuccess, true,
				dnswire.RR{Name: "sel._domainkey.example.com.", Type: dnswire.TypeCNAME, Data: &dnswire.CNAME{Target: "key.esp.example.net."}},
				dnswire.RR{Name: "key.esp.example.net.", Type: dnswire.TypeTXT, Data: &dnswire.TXT{Strings: []string{"v=DKIM1; ", "p="}}},
				dnswire.RR{Name: "unrelated.example.net.", Type: dnswire.TypeTXT, Data: &dnswire.TXT{Strings: []string{"x"}}},
			), nil
		},
	}}
	var log strings.Builder
	st := &Stub{Servers: []netip.AddrPort{s1, s2}, X: x, Log: &log}
	a, err := st.Lookup(context.Background(), "SEL._domainkey.example.com", dnswire.TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Secure || len(a.RRs) != 1 || a.TXT()[0] != "v=DKIM1; p=" || len(a.CNAMEs) != 1 || a.CNAMEs[0] != "key.esp.example.net." {
		t.Fatalf("%+v", a)
	}
	// Cached: no new query.
	if _, err := st.Lookup(context.Background(), "sel._domainkey.example.com.", dnswire.TypeTXT); err != nil || st.Queries() != 2 {
		t.Fatalf("queries=%d err=%v", st.Queries(), err)
	}
	if !strings.Contains(log.String(), "SERVFAIL") || !strings.Contains(log.String(), "ad=true") {
		t.Errorf("log = %q", log.String())
	}
}

func TestStubErrors(t *testing.T) {
	x := &scripted{h: map[netip.AddrPort]func(*dnswire.Msg) (*dnswire.Msg, error){
		s1: func(q *dnswire.Msg) (*dnswire.Msg, error) { return nil, errors.New("i/o timeout") },
		s2: func(q *dnswire.Msg) (*dnswire.Msg, error) { return reply(q, dnswire.RcodeRefused, false), nil },
	}}
	st := &Stub{Servers: []netip.AddrPort{s1, s2}, X: x}
	_, err := st.Lookup(context.Background(), "example.com", dnswire.TypeMX)
	if !errors.Is(err, ErrServer) || !strings.Contains(err.Error(), "i/o timeout") || !strings.Contains(err.Error(), "REFUSED") {
		t.Fatalf("err = %v", err)
	}
	if _, err := st.Lookup(context.Background(), "bad..name", dnswire.TypeMX); err == nil {
		t.Error("invalid name accepted")
	}
	if _, err := (&Stub{X: x}).Lookup(context.Background(), "example.com", dnswire.TypeMX); !errors.Is(err, ErrServer) {
		t.Errorf("no servers: %v", err)
	}
	// A referral (authoritative-only server) is not an answer.
	ref := &scripted{h: map[netip.AddrPort]func(*dnswire.Msg) (*dnswire.Msg, error){
		s1: func(q *dnswire.Msg) (*dnswire.Msg, error) {
			m := reply(q, dnswire.RcodeSuccess, false)
			m.RecursionAvailable = false
			m.Authority = []dnswire.RR{{Name: "com.", Type: dnswire.TypeNS, Data: &dnswire.NS{Host: "a.gtld-servers.net."}}}
			return m, nil
		},
	}}
	if _, err := (&Stub{Servers: []netip.AddrPort{s1}, X: ref}).Lookup(context.Background(), "example.com", dnswire.TypeMX); err == nil || !strings.Contains(err.Error(), "not a recursive resolver") {
		t.Errorf("referral: %v", err)
	}
	// NXDOMAIN is an answer, and is cached.
	nx := &scripted{h: map[netip.AddrPort]func(*dnswire.Msg) (*dnswire.Msg, error){
		s1: func(q *dnswire.Msg) (*dnswire.Msg, error) { return reply(q, dnswire.RcodeNXDomain, true), nil },
	}}
	st = &Stub{Servers: []netip.AddrPort{s1}, X: nx}
	for i := 0; i < 3; i++ {
		a, err := st.Lookup(context.Background(), "nope.example.com", dnswire.TypeTXT)
		if err != nil || !a.NXDomain() || !a.Empty() {
			t.Fatalf("%+v %v", a, err)
		}
	}
	if st.Queries() != 1 {
		t.Errorf("queries = %d", st.Queries())
	}
}

func TestStubCNAMELoop(t *testing.T) {
	x := &scripted{h: map[netip.AddrPort]func(*dnswire.Msg) (*dnswire.Msg, error){
		s1: func(q *dnswire.Msg) (*dnswire.Msg, error) {
			return reply(q, dnswire.RcodeSuccess, false,
				dnswire.RR{Name: "a.example.com.", Type: dnswire.TypeCNAME, Data: &dnswire.CNAME{Target: "b.example.com."}},
				dnswire.RR{Name: "b.example.com.", Type: dnswire.TypeCNAME, Data: &dnswire.CNAME{Target: "a.example.com."}}), nil
		},
	}}
	if _, err := (&Stub{Servers: []netip.AddrPort{s1}, X: x}).Lookup(context.Background(), "a.example.com", dnswire.TypeA); err == nil {
		t.Error("CNAME loop accepted")
	}
}

func TestStubConcurrentSingleFlight(t *testing.T) {
	var mu sync.Mutex
	n := 0
	x := &scripted{h: map[netip.AddrPort]func(*dnswire.Msg) (*dnswire.Msg, error){
		s1: func(q *dnswire.Msg) (*dnswire.Msg, error) {
			mu.Lock()
			n++
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			return reply(q, dnswire.RcodeSuccess, false), nil
		},
	}}
	st := &Stub{Servers: []netip.AddrPort{s1}, X: x}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = st.Lookup(context.Background(), "example.com", dnswire.TypeMX)
		}()
	}
	wg.Wait()
	if n != 1 {
		t.Errorf("%d queries for 10 concurrent identical lookups", n)
	}
}

func TestResolvConf(t *testing.T) {
	got, err := parseResolvConf(strings.NewReader("# comment\nnameserver 192.0.2.1\nnameserver fe80::1%eth0\nnameserver bogus\nsearch example.com\nnameserver 2001:db8::1\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := "192.0.2.1:53 [fe80::1%eth0]:53 [2001:db8::1]:53"
	var s []string
	for _, a := range got {
		s = append(s, a.String())
	}
	if strings.Join(s, " ") != want {
		t.Errorf("got %v", s)
	}
	got, _ = parseResolvConf(strings.NewReader("options edns0\n"))
	if len(got) != 2 || !got[0].Addr().IsLoopback() {
		t.Errorf("default = %v", got)
	}
	for in, want := range map[string]string{"192.0.2.1": "192.0.2.1:53", "192.0.2.1:5353": "192.0.2.1:5353", "2001:db8::1": "[2001:db8::1]:53", "[2001:db8::1]:54": "[2001:db8::1]:54"} {
		ap, err := ParseServer(in)
		if err != nil || ap.String() != want {
			t.Errorf("ParseServer(%q) = %v %v", in, ap, err)
		}
	}
	if _, err := ParseServer("dns.example.com"); err == nil {
		t.Error("host name accepted as resolver")
	}
}
