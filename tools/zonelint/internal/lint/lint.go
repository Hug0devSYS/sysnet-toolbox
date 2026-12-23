package lint

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/dnsname"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/zone"
)

// Input is one zone file to lint.
type Input struct {
	Path   string
	Origin dnsname.Name
	Res    *zone.Result
	// Prev is the previous revision of the zone (nil when not compared).
	Prev *zone.Result
	// PrevNote explains why there is no previous revision (new file, ...);
	// PrevErr is set when it could not be read.
	PrevNote string
	PrevErr  error
}

type zoneCtx struct {
	in   *Input
	res  *zone.Result
	m    *model
	c    *collector
	cfg  Config
	keys []string // node keys in a stable order (file order)
}

// Lint runs every check and returns one report per input, in input order.
func Lint(inputs []*Input, cfg Config) []*Report {
	if cfg.TTLMax == 0 {
		cfg.TTLMax = DefaultTTLMax
	}
	var ctxs []*zoneCtx
	for _, in := range inputs {
		rep := &Report{File: in.Path, Origin: in.Origin.String(), Findings: []Finding{}}
		z := &zoneCtx{in: in, res: in.Res, cfg: cfg,
			c: &collector{rep: rep, disabled: cfg.Disabled, fileDis: in.Res.Disabled}}
		z.m = buildModel(in.Origin, in.Res.Records)
		seen := map[string]bool{}
		for _, rr := range z.m.inZone {
			if k := rr.Owner.Key(); !seen[k] {
				seen[k] = true
				z.keys = append(z.keys, k)
			}
		}
		rep.Records = len(in.Res.Records)
		rep.Signed = z.m.signed
		if z.m.apex != nil {
			if s := z.m.apex.rrsets[zone.TypeSOA]; len(s) > 0 {
				if d, ok := s[0].Data.(zone.SOAData); ok {
					v := d.Serial
					rep.Serial = &v
				}
			}
		}
		z.checkParse()
		z.checkStructure()
		z.checkCNAME()
		z.checkDelegations()
		z.checkNames()
		z.checkRecords()
		z.checkDNSSEC()
		z.checkSerial()
		ctxs = append(ctxs, z)
	}
	crossZone(ctxs)
	var out []*Report
	for _, z := range ctxs {
		r := z.c.rep
		sort.SliceStable(r.Findings, func(i, j int) bool {
			a, b := r.Findings[i], r.Findings[j]
			if a.Severity != b.Severity {
				return a.Severity > b.Severity
			}
			if a.File != b.File {
				return a.File < b.File
			}
			return a.Line < b.Line
		})
		r.Status = Status(r.Findings)
		out = append(out, r)
	}
	return out
}

func (z *zoneCtx) checkParse() {
	for _, e := range z.res.Errors {
		f := Finding{Check: "syntax", Severity: Critical, File: e.File, Line: e.Line, Message: e.Msg}
		z.c.rep.Findings = append(z.c.rep.Findings, f) // never suppressed
	}
	if z.res.FatalErr != nil {
		z.c.rep.Findings = append(z.c.rep.Findings, Finding{Check: "syntax", Severity: Unknown, File: z.in.Path,
			Message: fmt.Sprintf("parsing stopped: %v", z.res.FatalErr)})
	}
	for _, rr := range z.res.Records {
		if !rr.Owner.IsSubdomainOf(z.in.Origin) {
			z.c.add("out-of-zone", Warning, rr, "", "owner %s is outside the zone %s: servers ignore this record", rr.Owner, z.in.Origin)
		}
	}
}

// contentSet returns the records of a zone as canonical strings, without
// the SOA serial and the signatures over the SOA (they change with it).
func contentSet(res *zone.Result, origin dnsname.Name) map[string]bool {
	out := map[string]bool{}
	for _, rr := range res.Records {
		if !rr.Owner.IsSubdomainOf(origin) {
			continue
		}
		rd := rr.RdataString()
		switch d := rr.Data.(type) {
		case zone.SOAData:
			d.Serial = 0
			rd = (&zone.RR{Data: d}).RdataString()
		case zone.RRSIGData:
			if d.Covered == zone.TypeSOA {
				continue
			}
		}
		out[fmt.Sprintf("%s %d %s %s %s", rr.Owner.Key(), rr.TTL, rr.Class, zone.TypeString(rr.Type), rd)] = true
	}
	return out
}

func soaSerial(res *zone.Result, origin dnsname.Name) (uint32, bool) {
	for _, rr := range res.Records {
		if d, ok := rr.Data.(zone.SOAData); ok && rr.Owner.Equal(origin) {
			return d.Serial, true
		}
	}
	return 0, false
}

func (z *zoneCtx) checkSerial() {
	in, c := z.in, z.c
	if in.PrevErr != nil {
		c.add("serial", Unknown, nil, in.Origin.String(), "previous revision not compared: %v", in.PrevErr)
		return
	}
	if in.Prev == nil {
		if in.PrevNote != "" {
			c.add("serial", Info, nil, in.Origin.String(), "%s", in.PrevNote)
		}
		return
	}
	cur, ok1 := soaSerial(in.Res, in.Origin)
	prev, ok2 := soaSerial(in.Prev, in.Origin)
	if !ok1 {
		return // reported by the soa check
	}
	var soa *zone.RR
	if z.m.apex != nil && len(z.m.apex.rrsets[zone.TypeSOA]) > 0 {
		soa = z.m.apex.rrsets[zone.TypeSOA][0]
	}
	if !ok2 || len(in.Prev.Errors) > 0 {
		c.add("serial", Info, soa, "", "previous revision has no usable SOA (or syntax errors): serial not compared")
		return
	}
	a, b := contentSet(in.Res, in.Origin), contentSet(in.Prev, in.Origin)
	changed := len(a) != len(b)
	added, removed := 0, 0
	for k := range a {
		if !b[k] {
			changed = true
			added++
		}
	}
	for k := range b {
		if !a[k] {
			removed++
		}
	}
	diff := fmt.Sprintf("%d record(s) added, %d removed", added, removed)
	switch {
	case cur == prev && changed:
		c.add("serial", Critical, soa, "", "zone content changed (%s) but the SOA serial is still %d: secondaries will not transfer it", diff, cur)
	case cur != prev && cur-prev == 1<<31:
		c.add("serial", Critical, soa, "", "serial changed from %d to %d (a difference of exactly 2^31): the comparison is undefined (RFC 1982)", prev, cur)
	case serialLess(cur, prev):
		c.add("serial", Critical, soa, "", "serial went backwards from %d to %d (RFC 1982 arithmetic): secondaries keep the old zone", prev, cur)
	case cur != prev && !changed:
		c.add("serial", Info, soa, "", "serial incremented from %d to %d without content change", prev, cur)
	}
}

// crossZone runs the checks that need several zones: delegations between
// loaded parents and children, and forward/reverse consistency.
func crossZone(zs []*zoneCtx) {
	byOrigin := map[string]*zoneCtx{}
	for _, z := range zs {
		if _, dup := byOrigin[z.m.origin.Key()]; !dup {
			byOrigin[z.m.origin.Key()] = z
		}
	}
	for _, p := range zs {
		for _, k := range sortedKeys(p.m.cuts) {
			cut := p.m.cuts[k]
			child := byOrigin[k]
			if child == nil || child == p || !p.m.authoritativeCut(cut) {
				continue
			}
			checkDelegation(p, child, p.m.nodes[k])
		}
	}
	checkReverse(zs)
}

func targetSet(rrs []*zone.RR) map[string]string {
	out := map[string]string{}
	for _, rr := range rrs {
		if t, ok := rr.TargetOf(); ok {
			out[t.Name.Key()] = t.Name.String()
		}
	}
	return out
}

func diffKeys(a, b map[string]string) (onlyA, onlyB []string) {
	for k, v := range a {
		if _, ok := b[k]; !ok {
			onlyA = append(onlyA, v)
		}
	}
	for k, v := range b {
		if _, ok := a[k]; !ok {
			onlyB = append(onlyB, v)
		}
	}
	sort.Strings(onlyA)
	sort.Strings(onlyB)
	return
}

func checkDelegation(p, child *zoneCtx, cutNode *node) {
	c := p.c
	pNS := cutNode.rrsets[zone.TypeNS]
	if child.m.apex == nil || !child.m.apex.has(zone.TypeNS) {
		return
	}
	cNS := child.m.apex.rrsets[zone.TypeNS]
	onlyP, onlyC := diffKeys(targetSet(pNS), targetSet(cNS))
	if len(onlyP) > 0 || len(onlyC) > 0 {
		var parts []string
		if len(onlyP) > 0 {
			parts = append(parts, "only in the parent: "+strings.Join(onlyP, " "))
		}
		if len(onlyC) > 0 {
			parts = append(parts, "only in the child ("+child.in.Path+"): "+strings.Join(onlyC, " "))
		}
		c.add("delegation-mismatch", Warning, pNS[0], "", "NS set of the delegation %s differs from the child zone apex: %s", cutNode.name, strings.Join(parts, "; "))
	}
	// Glue against the child's authoritative addresses.
	for _, ns := range targetSet(pNS) {
		t := dnsname.MustParse(ns)
		if !t.IsSubdomainOf(cutNode.name) {
			continue
		}
		gnode := p.m.nodes[t.Key()]
		if gnode == nil {
			continue
		}
		glue := addrSet(append(append([]*zone.RR(nil), gnode.rrsets[zone.TypeA]...), gnode.rrsets[zone.TypeAAAA]...))
		auth := addrSet(child.m.addressesOf(t))
		if len(glue) == 0 || len(auth) == 0 {
			continue
		}
		onlyG, onlyA := diffKeys(glue, auth)
		if len(onlyG) > 0 || len(onlyA) > 0 {
			first := gnode.rrsets[zone.TypeA]
			if len(first) == 0 {
				first = gnode.rrsets[zone.TypeAAAA]
			}
			c.add("glue-mismatch", Warning, first[0], "", "glue for %s (%s) differs from the child zone (%s)", t, joinVals(glue), joinVals(auth))
		}
	}
	// DS against the child's DNSKEYs.
	dss := cutNode.rrsets[zone.TypeDS]
	if len(dss) == 0 {
		if child.m.signed && p.m.signed {
			c.add("insecure-delegation", Info, pNS[0], "", "child zone %s is signed but the parent has no DS for it", cutNode.name)
		}
		return
	}
	keys := child.m.apex.rrsets[zone.TypeDNSKEY]
	if len(keys) == 0 {
		c.add("ds-mismatch", Critical, dss[0], "", "DS for %s but the child zone (%s) has no DNSKEY: validating resolvers return SERVFAIL", cutNode.name, child.in.Path)
		return
	}
	matched, checked := 0, 0
	var stale []*zone.RR
	for _, ds := range dss {
		d, ok := ds.Data.(zone.DSData)
		if !ok {
			continue
		}
		var h func([]byte) []byte
		switch d.DigestType {
		case 1:
			h = func(b []byte) []byte { s := sha1.Sum(b); return s[:] }
		case 2:
			h = func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
		case 4:
			h = func(b []byte) []byte { s := sha512.Sum384(b); return s[:] }
		default:
			continue
		}
		checked++
		ok = false
		for _, kr := range keys {
			k, isKey := kr.Data.(zone.DNSKEYData)
			if !isKey || k.Algorithm != d.Algorithm || k.KeyTag() != d.KeyTag {
				continue
			}
			buf := append(child.m.origin.Wire(true), k.Wire()...)
			if bytes.Equal(h(buf), d.Digest) {
				ok = true
				break
			}
		}
		if ok {
			matched++
		} else {
			stale = append(stale, ds)
		}
	}
	switch {
	case checked > 0 && matched == 0:
		c.add("ds-mismatch", Critical, dss[0], "", "no DS for %s matches a DNSKEY of the child zone: the chain of trust is broken (SERVFAIL)", cutNode.name)
	case len(stale) > 0:
		for _, ds := range stale {
			d := ds.Data.(zone.DSData)
			c.add("ds-mismatch", Warning, ds, "", "DS key tag %d (algorithm %d) matches no DNSKEY of the child zone (stale DS after a rollover?)", d.KeyTag, d.Algorithm)
		}
	}
}

func addrSet(rrs []*zone.RR) map[string]string {
	out := map[string]string{}
	for _, rr := range rrs {
		if d, ok := rr.Data.(zone.AddrData); ok {
			out[d.Addr.String()] = d.Addr.String()
		}
	}
	return out
}

func joinVals(m map[string]string) string {
	var v []string
	for _, s := range m {
		v = append(v, s)
	}
	sort.Strings(v)
	return strings.Join(v, " ")
}

var (
	inAddrArpa = dnsname.MustParse("in-addr.arpa.")
	ip6Arpa    = dnsname.MustParse("ip6.arpa.")
)

// ReverseName returns the in-addr.arpa or ip6.arpa name of an address.
func ReverseName(a netip.Addr) dnsname.Name {
	var labels []string
	if a.Is4() {
		b := a.As4()
		for i := 3; i >= 0; i-- {
			labels = append(labels, strconv.Itoa(int(b[i])))
		}
		labels = append(labels, "in-addr", "arpa")
	} else {
		b := a.As16()
		const hx = "0123456789abcdef"
		for i := 15; i >= 0; i-- {
			labels = append(labels, string(hx[b[i]&0xf]), string(hx[b[i]>>4]))
		}
		labels = append(labels, "ip6", "arpa")
	}
	n, _ := dnsname.FromLabels(labels...)
	return n
}

// addrFromReverse parses a full in-addr.arpa or ip6.arpa name.
func addrFromReverse(n dnsname.Name) (netip.Addr, bool) {
	l := n.Labels()
	switch {
	case n.IsSubdomainOf(inAddrArpa) && len(l) == 6:
		var b [4]byte
		for i := 0; i < 4; i++ {
			v, err := strconv.Atoi(l[3-i])
			if err != nil || v < 0 || v > 255 || l[3-i] != strconv.Itoa(v) {
				return netip.Addr{}, false
			}
			b[i] = byte(v)
		}
		return netip.AddrFrom4(b), true
	case n.IsSubdomainOf(ip6Arpa) && len(l) == 34:
		var b [16]byte
		for i := 0; i < 32; i++ {
			s := strings.ToLower(l[i])
			if len(s) != 1 || !strings.Contains("0123456789abcdef", s) {
				return netip.Addr{}, false
			}
			v := byte(strings.IndexByte("0123456789abcdef", s[0]))
			pos := 15 - i/2
			if i%2 == 0 {
				b[pos] |= v
			} else {
				b[pos] |= v << 4
			}
		}
		return netip.AddrFrom16(b), true
	}
	return netip.Addr{}, false
}

// findZone returns the loaded zone with the longest origin containing n.
func findZone(zs []*zoneCtx, n dnsname.Name) *zoneCtx {
	var best *zoneCtx
	for _, z := range zs {
		if n.IsSubdomainOf(z.m.origin) && (best == nil || z.m.origin.NumLabels() > best.m.origin.NumLabels()) {
			best = z
		}
	}
	return best
}

// resolvePTR follows CNAMEs (RFC 2317 classless delegation) across loaded
// zones. known is false when the answer depends on data not loaded.
func resolvePTR(zs []*zoneCtx, n dnsname.Name) (ptrs []*zone.RR, known bool) {
	for hop := 0; hop < 8; hop++ {
		z := findZone(zs, n)
		if z == nil {
			return nil, false
		}
		res, nd := z.m.lookup(n)
		switch res {
		case lookupNXDOMAIN:
			return nil, true
		case lookupExists, lookupWildcard:
		default:
			return nil, false
		}
		if nd == nil {
			return nil, true
		}
		if p := nd.rrsets[zone.TypePTR]; len(p) > 0 {
			return p, true
		}
		cn := nd.rrsets[zone.TypeCNAME]
		if len(cn) == 0 {
			return nil, true
		}
		t, _ := cn[0].TargetOf()
		n = t.Name
	}
	return nil, false
}

func isReverse(z *zoneCtx) bool {
	return z.m.origin.IsSubdomainOf(inAddrArpa) || z.m.origin.IsSubdomainOf(ip6Arpa)
}

func checkReverse(zs []*zoneCtx) {
	var rev, fwd []*zoneCtx
	for _, z := range zs {
		if isReverse(z) {
			rev = append(rev, z)
		} else {
			fwd = append(fwd, z)
		}
	}
	if len(rev) == 0 {
		return
	}
	// Forward -> reverse: every address in a loaded reverse zone has a PTR.
	for _, f := range fwd {
		for _, rr := range f.m.inZone {
			d, ok := rr.Data.(zone.AddrData)
			if !ok || rr.Owner.IsWildcard() || !f.m.authoritative(rr.Owner) {
				continue
			}
			rn := ReverseName(d.Addr)
			r := findZone(rev, rn)
			if r == nil {
				continue
			}
			ptrs, known := resolvePTR(zs, rn)
			if known && len(ptrs) == 0 {
				f.c.add("ptr-missing", Warning, rr, "", "no PTR for %s in %s (%s)", d.Addr, r.in.Path, rn)
			}
		}
	}
	// Reverse -> forward: PTR targets in a loaded forward zone have the
	// address (forward-confirmed reverse DNS). CNAMEs of RFC 2317
	// delegations map PTR owners back to addresses.
	alias := map[string]netip.Addr{}
	for _, r := range rev {
		for _, rr := range r.m.inZone {
			if rr.Type != zone.TypeCNAME {
				continue
			}
			if a, ok := addrFromReverse(rr.Owner); ok {
				t, _ := rr.TargetOf()
				alias[t.Name.Key()] = a
			}
		}
	}
	for _, r := range rev {
		for _, rr := range r.m.inZone {
			if rr.Type != zone.TypePTR || !r.m.authoritative(rr.Owner) {
				continue
			}
			a, ok := addrFromReverse(rr.Owner)
			if !ok {
				if a, ok = alias[rr.Owner.Key()]; !ok {
					continue
				}
			}
			t, _ := rr.TargetOf()
			f := findZone(fwd, t.Name)
			if f == nil || !f.m.authoritative(t.Name) {
				continue
			}
			res, _ := f.m.lookup(t.Name)
			if res == lookupNXDOMAIN {
				r.c.add("ptr-mismatch", Warning, rr, "", "PTR for %s points to %s, which does not exist in %s", a, t.Name, f.in.Path)
				continue
			}
			found := false
			for _, ar := range followAddrs(zs, t.Name) {
				if ad, ok := ar.Data.(zone.AddrData); ok && ad.Addr == a {
					found = true
					break
				}
			}
			if !found {
				r.c.add("ptr-mismatch", Warning, rr, "", "PTR for %s points to %s, which has no A/AAAA record with that address (forward-confirmed reverse DNS fails)", a, t.Name)
			}
		}
	}
}

// followAddrs returns the address records of n, following in-zone CNAMEs
// across loaded zones.
func followAddrs(zs []*zoneCtx, n dnsname.Name) []*zone.RR {
	for hop := 0; hop < 8; hop++ {
		z := findZone(zs, n)
		if z == nil {
			return nil
		}
		_, nd := z.m.lookup(n)
		if nd == nil {
			return nil
		}
		if cn := nd.rrsets[zone.TypeCNAME]; len(cn) > 0 {
			t, _ := cn[0].TargetOf()
			n = t.Name
			continue
		}
		return append(append([]*zone.RR(nil), nd.rrsets[zone.TypeA]...), nd.rrsets[zone.TypeAAAA]...)
	}
	return nil
}
