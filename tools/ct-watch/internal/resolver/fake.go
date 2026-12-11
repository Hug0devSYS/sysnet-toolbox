package resolver

import (
	"context"
	"net/netip"
	"sync"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/dnswire"
)

// Fake is an in-memory Resolver for tests. A name with no record of any
// type is NXDOMAIN; a name with records of other types is NODATA. Answers
// are marked Secure when the name is at or below one of SecureZones.
type Fake struct {
	mu          sync.Mutex
	rrs         map[cacheKey][]dnswire.RR
	names       map[string]bool
	errs        map[cacheKey]error
	cnames      map[string]string
	SecureZones []string
	// Calls counts lookups per "name TYPE".
	Calls map[string]int
}

// NewFake returns an empty Fake.
func NewFake() *Fake {
	return &Fake{rrs: map[cacheKey][]dnswire.RR{}, names: map[string]bool{}, errs: map[cacheKey]error{}, cnames: map[string]string{}, Calls: map[string]int{}}
}

func (f *Fake) add(name string, t dnswire.Type, d dnswire.RData) *Fake {
	n := dnswire.CanonicalName(name)
	k := cacheKey{n, t}
	f.rrs[k] = append(f.rrs[k], dnswire.RR{Name: n, Type: t, Class: dnswire.ClassINET, TTL: 300, Data: d})
	f.exist(n)
	return f
}

// exist marks a name and its ancestors (empty non-terminals, RFC 8020) as
// existing.
func (f *Fake) exist(n string) {
	for ; n != "." && n != ""; n = dnswire.Parent(n) {
		f.names[n] = true
	}
}

// TXT adds a TXT record made of the given character-strings.
func (f *Fake) TXT(name string, strs ...string) *Fake {
	return f.add(name, dnswire.TypeTXT, &dnswire.TXT{Strings: strs})
}

// MX adds an MX record.
func (f *Fake) MX(name string, pref uint16, host string) *Fake {
	return f.add(name, dnswire.TypeMX, &dnswire.MX{Preference: pref, Host: dnswire.Fqdn(host)})
}

// Addr adds A/AAAA records.
func (f *Fake) Addr(name string, addrs ...string) *Fake {
	for _, s := range addrs {
		a := netip.MustParseAddr(s)
		if a.Is4() {
			f.add(name, dnswire.TypeA, &dnswire.A{Addr: a})
		} else {
			f.add(name, dnswire.TypeAAAA, &dnswire.AAAA{Addr: a})
		}
	}
	return f
}

// TLSA adds a TLSA record.
func (f *Fake) TLSA(name string, usage, selector, mtype uint8, data []byte) *Fake {
	return f.add(name, dnswire.TypeTLSA, &dnswire.TLSA{Usage: usage, Selector: selector, MatchingType: mtype, Data: data})
}

// CAA adds a CAA record.
func (f *Fake) CAA(name string, flags uint8, tag, value string) *Fake {
	return f.add(name, dnswire.TypeCAA, &dnswire.CAA{Flags: flags, Tag: tag, Value: value})
}

// CNAME makes name an alias of target for every type.
func (f *Fake) CNAME(name, target string) *Fake {
	n := dnswire.CanonicalName(name)
	f.cnames[n] = dnswire.CanonicalName(target)
	f.exist(n)
	return f
}

// Fail makes lookups of name/type return err.
func (f *Fake) Fail(name string, t dnswire.Type, err error) *Fake {
	f.errs[cacheKey{dnswire.CanonicalName(name), t}] = err
	return f
}

func (f *Fake) secure(name string) bool {
	for _, z := range f.SecureZones {
		if dnswire.IsSubdomain(name, dnswire.CanonicalName(z)) {
			return true
		}
	}
	return false
}

// Lookup implements Resolver.
func (f *Fake) Lookup(ctx context.Context, name string, t dnswire.Type) (*Answer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	n := dnswire.CanonicalName(name)
	f.Calls[n+" "+t.String()]++
	if err, ok := f.errs[cacheKey{n, t}]; ok {
		return nil, err
	}
	a := &Answer{Name: n, Type: t, Secure: f.secure(n)}
	cur := n
	for i := 0; i < maxCNAME; i++ {
		tgt, ok := f.cnames[cur]
		if !ok || t == dnswire.TypeCNAME {
			break
		}
		a.CNAMEs = append(a.CNAMEs, tgt)
		a.Secure = a.Secure && f.secure(tgt)
		cur = tgt
	}
	a.RRs = append(a.RRs, f.rrs[cacheKey{cur, t}]...)
	if !f.names[cur] {
		a.Rcode = dnswire.RcodeNXDomain
	}
	return a, nil
}
