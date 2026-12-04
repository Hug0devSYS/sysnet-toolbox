// Package resolver is a small caching stub resolver: it sends recursive
// queries (RD=1, EDNS0 with DO=1) to the configured recursive resolvers,
// follows CNAME chains in the answer and reports the AD (authenticated
// data) bit, which tells whether a validating resolver could verify the
// answer with DNSSEC.
package resolver

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/mail-dns-audit/internal/transport"
)

// Answer is the outcome of one lookup.
type Answer struct {
	// Name is the queried name (fully qualified).
	Name string
	Type dnswire.Type
	// Rcode is NOERROR or NXDOMAIN; other rcodes are returned as errors.
	Rcode int
	// RRs holds the records of the requested type at the end of the CNAME
	// chain.
	RRs []dnswire.RR
	// CNAMEs lists the targets of the CNAME chain, in order.
	CNAMEs []string
	// Secure is true when the resolver set the AD bit.
	Secure bool
}

// NXDomain reports whether the name does not exist.
func (a *Answer) NXDomain() bool { return a.Rcode == dnswire.RcodeNXDomain }

// Empty reports whether the lookup produced no record of the requested
// type (NXDOMAIN or NODATA): a "void lookup" in RFC 7208 terms.
func (a *Answer) Empty() bool { return len(a.RRs) == 0 }

// TXT returns the joined character-strings of every TXT record.
func (a *Answer) TXT() []string {
	var out []string
	for _, rr := range a.RRs {
		if t, ok := rr.Data.(*dnswire.TXT); ok {
			out = append(out, t.Joined())
		}
	}
	return out
}

// Addrs returns the addresses of A/AAAA records.
func (a *Answer) Addrs() []netip.Addr {
	var out []netip.Addr
	for _, rr := range a.RRs {
		switch d := rr.Data.(type) {
		case *dnswire.A:
			out = append(out, d.Addr)
		case *dnswire.AAAA:
			out = append(out, d.Addr)
		}
	}
	return out
}

// Resolver looks names up.
type Resolver interface {
	Lookup(ctx context.Context, name string, t dnswire.Type) (*Answer, error)
}

// ErrServer is wrapped by errors caused by every resolver failing.
var ErrServer = errors.New("no resolver answered")

// Stub is the real Resolver. It is safe for concurrent use.
type Stub struct {
	Servers []netip.AddrPort
	X       transport.Exchanger
	// Log, when non-nil, receives one line per query sent.
	Log io.Writer

	mu      sync.Mutex
	cache   map[cacheKey]*call
	queries atomic.Int64
}

type cacheKey struct {
	name string
	t    dnswire.Type
}

type call struct {
	done chan struct{}
	ans  *Answer
	err  error
}

// Queries returns the number of queries sent so far.
func (s *Stub) Queries() int64 { return s.queries.Load() }

// maxCNAME bounds CNAME chains (a resolver would normally stop much earlier).
const maxCNAME = 8

// Lookup implements Resolver. Results (including NXDOMAIN) are cached for
// the lifetime of the Stub, and concurrent lookups of the same name share
// a single query.
func (s *Stub) Lookup(ctx context.Context, name string, t dnswire.Type) (*Answer, error) {
	if err := dnswire.ValidateName(name); err != nil {
		return nil, fmt.Errorf("invalid name %q: %w", name, err)
	}
	k := cacheKey{dnswire.CanonicalName(name), t}
	s.mu.Lock()
	if s.cache == nil {
		s.cache = map[cacheKey]*call{}
	}
	if c, ok := s.cache[k]; ok {
		s.mu.Unlock()
		select {
		case <-c.done:
			return c.ans, c.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c := &call{done: make(chan struct{})}
	s.cache[k] = c
	s.mu.Unlock()

	c.ans, c.err = s.lookup(ctx, k.name, t)
	if c.err != nil && ctx.Err() != nil {
		// Do not cache cancellations.
		s.mu.Lock()
		delete(s.cache, k)
		s.mu.Unlock()
	}
	close(c.done)
	return c.ans, c.err
}

func (s *Stub) lookup(ctx context.Context, name string, t dnswire.Type) (*Answer, error) {
	if len(s.Servers) == 0 {
		return nil, fmt.Errorf("%w: no resolver configured", ErrServer)
	}
	var errs []string
	for _, srv := range s.Servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		q := dnswire.NewQuery(transport.RandomID(), name, t, true)
		q.RecursionDesired = true
		s.queries.Add(1)
		start := time.Now()
		resp, _, err := s.X.Exchange(ctx, srv, q)
		if s.Log != nil {
			switch {
			case err != nil:
				fmt.Fprintf(s.Log, "query %s %s @%s: %v\n", name, t, srv, err)
			default:
				fmt.Fprintf(s.Log, "query %s %s @%s: %s ad=%t answers=%d (%s)\n", name, t, srv,
					dnswire.RcodeString(resp.Rcode), resp.AuthenticData, len(resp.Answer), time.Since(start).Round(time.Millisecond))
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			errs = append(errs, fmt.Sprintf("%s: %v", srv, err))
			continue
		}
		if resp.Rcode != dnswire.RcodeSuccess && resp.Rcode != dnswire.RcodeNXDomain {
			errs = append(errs, fmt.Sprintf("%s: %s", srv, dnswire.RcodeString(resp.Rcode)))
			continue
		}
		if !resp.RecursionAvailable && len(resp.Answer) == 0 && resp.Rcode == dnswire.RcodeSuccess && len(resp.Authority) > 0 && isReferral(resp) {
			errs = append(errs, fmt.Sprintf("%s: not a recursive resolver (referral)", srv))
			continue
		}
		return extract(name, t, resp)
	}
	return nil, fmt.Errorf("%w for %s %s: %s", ErrServer, strings.TrimSuffix(name, "."), t, strings.Join(errs, "; "))
}

func isReferral(m *dnswire.Msg) bool {
	for _, rr := range m.Authority {
		if rr.Type == dnswire.TypeSOA {
			return false
		}
	}
	return true
}

func extract(name string, t dnswire.Type, resp *dnswire.Msg) (*Answer, error) {
	a := &Answer{Name: name, Type: t, Rcode: resp.Rcode, Secure: resp.AuthenticData}
	cur := name
	seen := map[string]bool{}
	for i := 0; ; i++ {
		var found bool
		for _, rr := range resp.Answer {
			if rr.Type == t && dnswire.EqualNames(rr.Name, cur) {
				a.RRs = append(a.RRs, rr)
				found = true
			}
		}
		if found || t == dnswire.TypeCNAME {
			break
		}
		next := ""
		for _, rr := range resp.Answer {
			if c, ok := rr.Data.(*dnswire.CNAME); ok && dnswire.EqualNames(rr.Name, cur) {
				next = c.Target
				break
			}
		}
		if next == "" {
			break
		}
		if seen[dnswire.CanonicalName(next)] || i >= maxCNAME {
			return nil, fmt.Errorf("CNAME loop or chain too long at %s", next)
		}
		seen[dnswire.CanonicalName(next)] = true
		a.CNAMEs = append(a.CNAMEs, next)
		cur = next
	}
	// A CNAME chain that ends in NXDOMAIN is reported with the final
	// rcode by the resolver; nothing to adjust here.
	return a, nil
}

// SystemServers parses a resolv.conf-format file and returns its
// nameservers on port 53. Per resolv.conf(5), an empty list means the
// local host.
func SystemServers(path string) ([]netip.AddrPort, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseResolvConf(f)
}

func parseResolvConf(r io.Reader) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(f[1])
		if err != nil {
			continue // ignore garbage like glibc does
		}
		out = append(out, netip.AddrPortFrom(addr, 53))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		out = append(out, netip.MustParseAddrPort("127.0.0.1:53"), netip.MustParseAddrPort("[::1]:53"))
	}
	return out, nil
}

// ParseServer parses "addr", "addr:port" or "[v6]:port".
func ParseServer(s string) (netip.AddrPort, error) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, nil
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid resolver address %q", s)
	}
	return netip.AddrPortFrom(a, 53), nil
}
