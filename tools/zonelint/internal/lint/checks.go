package lint

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/dnsname"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/zone"
)

// Config holds the thresholds of the checks.
type Config struct {
	Now      time.Time
	SigWarn  time.Duration // 0 disables the expiring-soon warning
	TTLMax   uint32
	Disabled map[string]bool
}

// DefaultTTLMax is the default --ttl-max (7 days, the cap of RFC 8767).
const DefaultTTLMax = 604800

func (z *zoneCtx) checkStructure() {
	m, c := z.m, z.c
	// SOA.
	var soas []*zone.RR
	for _, rr := range m.inZone {
		if rr.Type == zone.TypeSOA {
			soas = append(soas, rr)
		}
	}
	apexSOA := 0
	for _, rr := range soas {
		if !rr.Owner.Equal(m.origin) {
			c.add("soa", Critical, rr, "", "SOA record below the apex (%s is not the zone origin %s)", rr.Owner, m.origin)
			continue
		}
		apexSOA++
		if apexSOA > 1 {
			c.add("soa", Critical, rr, "", "more than one SOA record at the apex")
		}
	}
	if apexSOA == 0 && len(z.res.Errors) == 0 {
		c.add("soa", Critical, nil, m.origin.String(), "no SOA record at the zone apex %s", m.origin)
	}
	if m.apex != nil {
		if s := m.apex.rrsets[zone.TypeSOA]; len(s) > 0 {
			z.checkSOA(s[0])
		}
	}
	// Apex NS.
	if m.apex == nil || !m.apex.has(zone.TypeNS) {
		if len(z.res.Errors) == 0 {
			c.add("ns", Critical, nil, m.origin.String(), "no NS record at the zone apex")
		}
	} else if ns := uniqueTargets(m.apex.rrsets[zone.TypeNS]); len(ns) == 1 {
		c.add("ns", Warning, m.apex.rrsets[zone.TypeNS][0], "", "only one name server (%s): RFC 1034 4.1 and BCP 16 require at least two", ns[0])
	}
}

func uniqueTargets(rrs []*zone.RR) []string {
	seen := map[string]bool{}
	var out []string
	for _, rr := range rrs {
		if t, ok := rr.TargetOf(); ok && !seen[t.Name.Key()] {
			seen[t.Name.Key()] = true
			out = append(out, t.Name.String())
		}
	}
	return out
}

func (z *zoneCtx) checkSOA(rr *zone.RR) {
	d, ok := rr.Data.(zone.SOAData)
	if !ok {
		return
	}
	c := z.c
	var p []string
	if d.Refresh < 1200 {
		p = append(p, fmt.Sprintf("refresh %s is below 20m (RFC 1912 2.2)", zone.FormatTTL(d.Refresh)))
	}
	if d.Retry >= d.Refresh {
		p = append(p, fmt.Sprintf("retry %s is not shorter than refresh %s", zone.FormatTTL(d.Retry), zone.FormatTTL(d.Refresh)))
	}
	if d.Expire < 604800 {
		p = append(p, fmt.Sprintf("expire %s is below 1w: secondaries drop the zone after a short primary outage (RFC 1912 suggests 2-4w, RIPE-203 1000h)", zone.FormatTTL(d.Expire)))
	}
	if uint64(d.Expire) < uint64(d.Refresh)+uint64(d.Retry) {
		p = append(p, fmt.Sprintf("expire %s is shorter than refresh + retry", zone.FormatTTL(d.Expire)))
	}
	if d.Minimum > 86400 {
		p = append(p, fmt.Sprintf("minimum (negative caching TTL) %s exceeds 1d; RFC 2308 recommends 1-3h", zone.FormatTTL(d.Minimum)))
	}
	if len(p) > 0 {
		c.add("soa-timers", Warning, rr, "", "SOA timers: %s", strings.Join(p, "; "))
	}
	for _, l := range d.RName.Name.Labels() {
		if strings.Contains(l, "@") {
			c.add("soa-rname", Warning, rr, "", "SOA RNAME %s contains '@': write the mailbox with a dot (hostmaster@example.com is hostmaster.example.com.)", d.RName.Name)
			break
		}
	}
	if d.Serial >= 1970010100 && d.Serial <= 2199123199 {
		y, mo, dd := int(d.Serial/1000000), int(d.Serial/10000%100), int(d.Serial/100%100)
		t := time.Date(y, time.Month(mo), dd, 0, 0, 0, 0, time.UTC)
		switch {
		case t.Year() != y || int(t.Month()) != mo || t.Day() != dd:
			c.add("soa-serial", Info, rr, "", "serial %d looks like YYYYMMDDnn but %04d-%02d-%02d is not a valid date", d.Serial, y, mo, dd)
		case !z.cfg.Now.IsZero() && t.After(z.cfg.Now.Add(48*time.Hour)):
			c.add("soa-serial", Info, rr, "", "date-based serial %d is in the future (%s): later edits must keep counting from it", d.Serial, t.Format("2006-01-02"))
		}
	}
	if !d.MName.Name.Equal(z.m.origin) && d.MName.Name.IsSubdomainOf(z.m.origin) {
		if ok, l := d.MName.Name.IsHostname(false); !ok {
			c.add("hostname", Warning, rr, d.MName.Name.String(), "SOA MNAME %s is not a valid host name (label %q)", d.MName.Name, l)
		}
	}
}

func (z *zoneCtx) checkCNAME() {
	m, c := z.m, z.c
	for _, k := range z.keys {
		n := m.nodes[k]
		cn := n.rrsets[zone.TypeCNAME]
		if len(cn) == 0 {
			continue
		}
		if n.name.Equal(m.origin) {
			c.add("cname", Critical, cn[0], "", "CNAME at the zone apex: the apex must hold SOA and NS (RFC 1034 3.6.2); use ALIAS/ANAME at your provider or A/AAAA records")
		}
		if len(cn) > 1 && !sameRdata(cn) {
			c.add("cname", Critical, cn[1], "", "several CNAME records at %s (only one is allowed)", n.name)
		}
		var other []string
		for _, t := range n.order {
			if t == zone.TypeCNAME || t == zone.TypeRRSIG || t == zone.TypeNSEC {
				continue
			}
			other = append(other, zone.TypeString(t))
		}
		if len(other) > 0 && !n.name.Equal(m.origin) {
			c.add("cname", Critical, cn[0], "", "CNAME next to other data at %s (%s): a CNAME owner can have no other records (RFC 1034 3.6.2, RFC 2181 10.1)", n.name, strings.Join(other, ", "))
		}
	}
	// Loops inside the zone.
	reported := map[string]bool{}
	for _, k := range z.keys {
		n := m.nodes[k]
		if !n.has(zone.TypeCNAME) || reported[k] {
			continue
		}
		seen := map[string]bool{k: true}
		path := []string{n.name.String()}
		cur := n
		for steps := 0; steps < 32; steps++ {
			t, _ := cur.rrsets[zone.TypeCNAME][0].TargetOf()
			tk := t.Name.Key()
			if seen[tk] {
				if tk == k {
					for p := range seen {
						reported[p] = true
					}
					c.add("cname", Critical, n.rrsets[zone.TypeCNAME][0], "", "CNAME loop: %s -> %s", strings.Join(path, " -> "), t.Name)
				}
				break
			}
			nx := m.nodes[tk]
			if nx == nil || !nx.has(zone.TypeCNAME) {
				break
			}
			seen[tk] = true
			path = append(path, t.Name.String())
			cur = nx
		}
	}
}

func sameRdata(rrs []*zone.RR) bool {
	for _, r := range rrs[1:] {
		if r.RdataString() != rrs[0].RdataString() {
			return false
		}
	}
	return true
}

// checkDelegations covers occluded data, glue and in-zone name servers.
func (z *zoneCtx) checkDelegations() {
	m, c := z.m, z.c
	nsTargets := map[string]bool{}
	for _, rr := range m.inZone {
		if rr.Type == zone.TypeNS {
			if t, ok := rr.TargetOf(); ok {
				nsTargets[t.Name.Key()] = true
			}
		}
	}
	for _, rr := range m.inZone {
		if d, below := m.belowDNAME(rr.Owner); below {
			c.add("occluded", Warning, rr, "", "%s record below the DNAME at %s is never served (RFC 6672 2.4)", zone.TypeString(rr.Type), d)
			continue
		}
		cut, at, found := m.cutFor(rr.Owner)
		if !found {
			continue
		}
		isAddr := rr.Type == zone.TypeA || rr.Type == zone.TypeAAAA
		switch {
		case isAddr:
			if !nsTargets[rr.Owner.Key()] {
				c.add("glue-unused", Warning, rr, "", "%s record below the delegation %s is not used by any NS record (stale glue, never served authoritatively)", zone.TypeString(rr.Type), cut)
			}
		case at && (rr.Type == zone.TypeNS || rr.Type == zone.TypeDS || rr.Type == zone.TypeRRSIG || rr.Type == zone.TypeNSEC):
		default:
			where := "below"
			if at {
				where = "at"
			}
			c.add("occluded", Warning, rr, "", "%s record %s the delegation point %s is occluded: the child zone answers for it", zone.TypeString(rr.Type), where, cut)
		}
	}
	// Name servers of the apex and of every delegation.
	for _, k := range z.keys {
		n := m.nodes[k]
		nsset := n.rrsets[zone.TypeNS]
		if len(nsset) == 0 {
			continue
		}
		if !n.name.Equal(m.origin) && !m.authoritativeCut(n.name) {
			continue // a delegation below another delegation is occluded
		}
		for _, rr := range nsset {
			t, _ := rr.TargetOf()
			if !t.Name.IsSubdomainOf(m.origin) {
				continue // out of bailiwick: no glue possible here
			}
			if _, _, below := m.cutFor(t.Name); below {
				nd := m.nodes[t.Name.Key()]
				if nd == nil || (!nd.has(zone.TypeA) && !nd.has(zone.TypeAAAA)) {
					what := "delegation of " + n.name.String()
					if n.name.Equal(m.origin) {
						what = "apex NS"
					}
					c.add("glue-missing", Critical, rr, "", "name server %s (%s) is below a delegation but has no glue A/AAAA: resolvers cannot reach it", t.Name, what)
				}
				continue
			}
			res, nd := m.lookup(t.Name)
			switch {
			case res == lookupDNAME:
			case res == lookupNXDOMAIN:
				c.add("ns-target", Critical, rr, "", "name server %s does not exist in the zone", t.Name)
			case nd != nil && nd.has(zone.TypeCNAME):
				c.add("target-cname", Warning, rr, "", "name server %s is a CNAME (RFC 2181 10.3)", t.Name)
			case nd == nil || (!nd.has(zone.TypeA) && !nd.has(zone.TypeAAAA)):
				c.add("ns-target", Critical, rr, "", "name server %s has no A/AAAA record in the zone", t.Name)
			}
		}
	}
}

// authoritativeCut reports whether the delegation at n is the highest one
// on its branch (and not below a DNAME).
func (m *model) authoritativeCut(n dnsname.Name) bool {
	c, _, found := m.cutFor(n)
	if !found || !c.Equal(n) {
		return false
	}
	_, dn := m.belowDNAME(n)
	return !dn
}

var commonTLDs = map[string]bool{
	"com": true, "net": true, "org": true, "edu": true, "gov": true, "mil": true, "int": true, "info": true,
	"biz": true, "io": true, "arpa": true, "eu": true, "de": true, "fr": true, "uk": true, "nl": true,
	"be": true, "ch": true, "it": true, "es": true, "ca": true, "us": true, "au": true, "jp": true,
	"cloud": true, "dev": true, "app": true, "local": true, "lan": true, "internal": true, "corp": true,
}

// suspiciousName returns why a name probably lacks its trailing dot.
func (m *model) suspiciousName(n dnsname.Name, rel bool) string {
	if !n.IsSubdomainOf(m.origin) || m.origin.IsRoot() {
		return ""
	}
	r := n.RelativeTo(m.origin)
	k := m.origin.NumLabels()
	if len(r) >= k {
		doubled, err := dnsname.FromLabels(r[len(r)-k:]...)
		if err == nil && doubled.Equal(m.origin) {
			return fmt.Sprintf("%s contains the origin twice: the trailing dot is probably missing", n)
		}
	}
	if rel && len(r) >= 2 && commonTLDs[strings.ToLower(r[len(r)-1])] {
		return fmt.Sprintf("%s was written relative but ends in .%s: did you mean %s.?", n, r[len(r)-1], strings.Join(r, "."))
	}
	return ""
}

func ipLiteral(t zone.Target, origin dnsname.Name) bool {
	labels := t.Name.Labels()
	if t.Rel && t.Name.IsSubdomainOf(origin) {
		labels = t.Name.RelativeTo(origin)
	}
	if len(labels) == 4 {
		all := true
		for _, l := range labels {
			v, err := strconv.Atoi(l)
			if err != nil || v < 0 || v > 255 || l != strconv.Itoa(v) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	if len(labels) > 0 && strings.Contains(labels[0], ":") {
		if _, err := netip.ParseAddr(strings.Trim(labels[0], "[]")); err == nil {
			return true
		}
	}
	return false
}

// checkNames covers targets, missing dots, IP literals and host names.
func (z *zoneCtx) checkNames() {
	m, c := z.m, z.c
	hostReported := map[string]bool{}
	host := func(rr *zone.RR, n dnsname.Name, what string, wildcard bool) {
		if hostReported[n.Key()] {
			return
		}
		if ok, l := n.IsHostname(wildcard); !ok {
			hostReported[n.Key()] = true
			c.add("hostname", Warning, rr, n.String(), "%s %s is not a valid host name (label %q breaks the letters/digits/hyphen rule of RFC 952/1123)", what, n, l)
		}
	}
	ownerReported := map[string]bool{}
	mxByOwner := map[string][]*zone.RR{}
	for _, rr := range m.inZone {
		if !ownerReported[rr.Owner.Key()] {
			ownerReported[rr.Owner.Key()] = true
			if why := m.suspiciousName(rr.Owner, rr.OwnerRel); why != "" {
				c.add("missing-dot", Warning, rr, "", "owner %s", why)
			}
		}
		if (rr.Type == zone.TypeA || rr.Type == zone.TypeAAAA) && m.authoritative(rr.Owner) {
			host(rr, rr.Owner, "address record owner", true)
		}
		if rr.Type == zone.TypeSRV && m.authoritative(rr.Owner) {
			if rr.Owner.NumLabels() < 2 || !strings.HasPrefix(rr.Owner.Label(0), "_") || !strings.HasPrefix(rr.Owner.Label(1), "_") {
				c.add("srv-name", Info, rr, "", "SRV owner %s is not of the form _service._proto.name (RFC 2782)", rr.Owner)
			}
		}
		t, ok := rr.TargetOf()
		if !ok || rr.Type == zone.TypeDNAME {
			continue
		}
		if rr.Type == zone.TypeMX {
			mxByOwner[rr.Owner.Key()] = append(mxByOwner[rr.Owner.Key()], rr)
		}
		if t.Name.IsRoot() {
			continue
		}
		if !m.authoritative(rr.Owner) && rr.Type != zone.TypeNS {
			continue
		}
		critical := rr.Type == zone.TypeMX || rr.Type == zone.TypeNS
		if ipLiteral(t, m.origin) {
			sev := Warning
			if critical {
				sev = Critical
			}
			c.add("target-ip", sev, rr, "", "%s target %s is an IP address written as a name: %s records need a host name with A/AAAA records", zone.TypeString(rr.Type), t.Name, zone.TypeString(rr.Type))
			continue
		}
		if why := m.suspiciousName(t.Name, t.Rel); why != "" {
			c.add("missing-dot", Warning, rr, "", "%s target %s", zone.TypeString(rr.Type), why)
			continue
		}
		switch rr.Type {
		case zone.TypeMX:
			host(rr, t.Name, "MX target", false)
		case zone.TypeNS:
			host(rr, t.Name, "NS target", false)
			continue // checked in checkDelegations
		}
		if !t.Name.IsSubdomainOf(m.origin) {
			continue
		}
		res, nd := m.lookup(t.Name)
		switch res {
		case lookupNXDOMAIN:
			c.add("target-missing", Warning, rr, "", "%s target %s does not exist in the zone (NXDOMAIN)", zone.TypeString(rr.Type), t.Name)
			continue
		case lookupExists, lookupWildcard:
		default:
			continue
		}
		needsAddr := rr.Type == zone.TypeMX || rr.Type == zone.TypeSRV || rr.Type == zone.TypeSVCB || rr.Type == zone.TypeHTTPS
		if !needsAddr {
			continue
		}
		if nd != nil && nd.has(zone.TypeCNAME) {
			if rr.Type == zone.TypeMX || rr.Type == zone.TypeSRV {
				c.add("target-cname", Warning, rr, "", "%s target %s is a CNAME (RFC 2181 10.3 / RFC 2782 forbid aliases here)", zone.TypeString(rr.Type), t.Name)
			}
			continue
		}
		if nd == nil || (!nd.has(zone.TypeA) && !nd.has(zone.TypeAAAA)) {
			c.add("target-no-address", Warning, rr, "", "%s target %s has no A/AAAA record", zone.TypeString(rr.Type), t.Name)
		}
	}
	// Null MX (RFC 7505).
	for _, k := range sortedKeys(mxByOwner) {
		rrs := mxByOwner[k]
		null, other := 0, 0
		for _, rr := range rrs {
			d := rr.Data.(zone.MXData)
			if d.Target.Name.IsRoot() {
				null++
				if d.Pref != 0 {
					c.add("null-mx", Warning, rr, "", "null MX with preference %d: RFC 7505 requires 0", d.Pref)
				}
			} else {
				other++
			}
		}
		if null > 0 && other > 0 {
			c.add("null-mx", Warning, rrs[0], "", "null MX mixed with %d other MX record(s): RFC 7505 3 says a null MX must be the only one", other)
		}
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// checkRecords covers TTLs, duplicates, classes, TXT policies and CAA.
func (z *zoneCtx) checkRecords() {
	m, c := z.m, z.c
	classes := map[string]*zone.RR{}
	implicit := 0
	var firstImplicit *zone.RR
	for _, rr := range m.inZone {
		if _, ok := classes[rr.Class]; !ok {
			classes[rr.Class] = rr
		}
		if rr.TTL > z.cfg.TTLMax {
			c.add("ttl-range", Warning, rr, "", "TTL %d (%s) exceeds %s: resolvers cap it (RFC 8767) and a typo here pins a record for a long time", rr.TTL, zone.FormatTTL(rr.TTL), zone.FormatTTL(z.cfg.TTLMax))
		} else if rr.TTL == 0 && rr.Type != zone.TypeSOA {
			c.add("ttl-range", Info, rr, "", "TTL 0: the record is never cached")
		}
		if rr.TTLSource == zone.TTLPrevious || rr.TTLSource == zone.TTLSOAMin {
			implicit++
			if firstImplicit == nil {
				firstImplicit = rr
			}
		}
		if rr.Type == zone.TypeSPF {
			c.add("txt-policy", Info, rr, "", "SPF RR type 99 is deprecated (RFC 7208 3.1): only the TXT record is used")
		}
		if d, ok := rr.Data.(zone.CAAData); ok {
			z.checkCAA(rr, d)
		}
	}
	for _, k := range z.keys {
		n := m.nodes[k]
		for _, t := range n.order {
			rrs := n.rrsets[t]
			if len(rrs) < 2 {
				continue
			}
			seen := make(map[string]bool, len(rrs))
			for _, rr := range rrs {
				dk := rr.Class + " " + rr.RdataString()
				if seen[dk] {
					c.add("duplicate", Info, rr, "", "duplicate %s record (identical to an earlier one; servers keep only one)", zone.TypeString(rr.Type))
				}
				seen[dk] = true
			}
			groups := [][]*zone.RR{rrs}
			if t == zone.TypeRRSIG {
				// RRSIGs form one set per covered type.
				byCov := map[uint16][]*zone.RR{}
				var order []uint16
				for _, rr := range rrs {
					cov := uint16(0)
					if d, ok := rr.Data.(zone.RRSIGData); ok {
						cov = d.Covered
					}
					if _, ok := byCov[cov]; !ok {
						order = append(order, cov)
					}
					byCov[cov] = append(byCov[cov], rr)
				}
				groups = groups[:0]
				for _, cov := range order {
					groups = append(groups, byCov[cov])
				}
			}
			for _, g := range groups {
				var list []string
				var ttls []uint32
				for _, rr := range g {
					known := false
					for _, v := range ttls {
						known = known || v == rr.TTL
					}
					if !known {
						ttls = append(ttls, rr.TTL)
						list = append(list, strconv.FormatUint(uint64(rr.TTL), 10))
					}
				}
				if len(ttls) > 1 {
					c.add("ttl-mismatch", Warning, g[1], "", "%s RRset with different TTLs (%s): servers use one TTL for the whole set (RFC 2181 5.2)", zone.TypeString(g[0].Type), strings.Join(list, ", "))
				}
			}
		}
	}
	if implicit > 0 && !z.res.HasDefaultTTL {
		c.add("no-default-ttl", Info, firstImplicit, "", "no $TTL directive: %d record(s) take their TTL from the previous record or the SOA minimum (RFC 2308 4)", implicit)
	}
	if len(classes) > 1 {
		var cl []string
		for k := range classes {
			cl = append(cl, k)
		}
		sort.Strings(cl)
		c.add("class", Critical, nil, m.origin.String(), "records of several classes in one zone (%s): servers refuse the zone", strings.Join(cl, ", "))
	} else {
		for cl, rr := range classes {
			if cl != "IN" {
				c.add("class", Info, rr, m.origin.String(), "zone uses class %s, not IN", cl)
			}
		}
	}
	// SPF and DMARC policies: one per name.
	for _, k := range z.keys {
		n := m.nodes[k]
		spf, dmarc := 0, 0
		var spfRR, dmarcRR *zone.RR
		for _, rr := range n.rrsets[zone.TypeTXT] {
			d, ok := rr.Data.(zone.TXTData)
			if !ok {
				continue
			}
			s := strings.ToLower(d.Joined())
			if s == "v=spf1" || strings.HasPrefix(s, "v=spf1 ") {
				spf++
				if spf == 2 {
					spfRR = rr
				}
			}
			if n.name.NumLabels() > 0 && strings.EqualFold(n.name.Label(0), "_dmarc") && strings.HasPrefix(strings.ReplaceAll(s, " ", ""), "v=dmarc1") {
				dmarc++
				if dmarc == 2 {
					dmarcRR = rr
				}
			}
		}
		if spfRR != nil {
			c.add("txt-policy", Critical, spfRR, "", "%d SPF policies (v=spf1) at %s: receivers return permerror (RFC 7208 4.5)", spf, n.name)
		}
		if dmarcRR != nil {
			c.add("txt-policy", Critical, dmarcRR, "", "%d DMARC records at %s: receivers ignore DMARC for the domain (RFC 7489 6.6.3)", dmarc, n.name)
		}
	}
}

var caaKnown = map[string]bool{"issue": true, "issuewild": true, "iodef": true, "issuemail": true, "issuevmc": true, "contactemail": true, "contactphone": true}

func (z *zoneCtx) checkCAA(rr *zone.RR, d zone.CAAData) {
	tag := d.Tag
	valid := tag != "" && len(tag) <= 15
	for i := 0; i < len(tag) && valid; i++ {
		ch := tag[i]
		valid = ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9'
	}
	switch {
	case !valid:
		z.c.add("caa", Warning, rr, "", "CAA tag %q is invalid (1-15 letters or digits, RFC 8659 4.1)", tag)
	case !caaKnown[strings.ToLower(tag)] && d.Flags&128 != 0:
		z.c.add("caa", Warning, rr, "", "unknown CAA tag %q with the critical flag: every CA must refuse to issue for this name (RFC 8659 4.1)", tag)
	case d.Flags&^128 != 0:
		z.c.add("caa", Info, rr, "", "CAA flags %d use reserved bits", d.Flags)
	}
}

// checkDNSSEC covers RRSIG validity periods, DS/DNSKEY placement, unsigned
// RRsets and insecure delegations.
func (z *zoneCtx) checkDNSSEC() {
	m, c := z.m, z.c
	now := uint32(z.cfg.Now.Unix())
	var expired, notYet, expiring int
	var firstExp, firstNotYet, firstExpiring *zone.RR
	var soonest uint32
	for _, rr := range m.inZone {
		switch rr.Type {
		case zone.TypeDS:
			if rr.Owner.Equal(m.origin) {
				c.add("dnssec-placement", Critical, rr, "", "DS record at the zone apex: DS belongs in the parent zone")
			} else if _, ok := m.cuts[rr.Owner.Key()]; !ok {
				c.add("dnssec-placement", Critical, rr, "", "DS record at %s, which is not a delegation point (no NS)", rr.Owner)
			}
		case zone.TypeDNSKEY:
			if !rr.Owner.Equal(m.origin) {
				c.add("dnssec-placement", Warning, rr, "", "DNSKEY record outside the zone apex is never used for validation")
			}
		}
		d, ok := rr.Data.(zone.RRSIGData)
		if !ok || z.cfg.Now.IsZero() {
			continue
		}
		switch {
		case serialLess(d.Expiration, now):
			expired++
			if firstExp == nil {
				firstExp = rr
			}
		case serialLess(now, d.Inception):
			notYet++
			if firstNotYet == nil {
				firstNotYet = rr
			}
		case z.cfg.SigWarn > 0 && int64(d.Expiration-now) < int64(z.cfg.SigWarn/time.Second):
			expiring++
			if firstExpiring == nil || serialLess(d.Expiration, soonest) {
				firstExpiring, soonest = rr, d.Expiration
			}
		}
	}
	if expired > 0 {
		e := firstExp.Data.(zone.RRSIGData)
		c.add("rrsig-time", Critical, firstExp, "", "%d RRSIG(s) expired (first: covering %s, expired %s): validating resolvers return SERVFAIL", expired, zone.TypeString(e.Covered), time.Unix(int64(e.Expiration), 0).UTC().Format(time.RFC3339))
	}
	if notYet > 0 {
		e := firstNotYet.Data.(zone.RRSIGData)
		c.add("rrsig-time", Critical, firstNotYet, "", "%d RRSIG(s) not yet valid (first: covering %s, inception %s)", notYet, zone.TypeString(e.Covered), time.Unix(int64(e.Inception), 0).UTC().Format(time.RFC3339))
	}
	if expiring > 0 {
		c.add("rrsig-time", Warning, firstExpiring, "", "%d RRSIG(s) expire within %s (soonest %s): re-sign the zone", expiring, zone.FormatTTL(uint32(z.cfg.SigWarn/time.Second)), time.Unix(int64(soonest), 0).UTC().Format(time.RFC3339))
	}
	if m.hasSig {
		missing := 0
		var first *zone.RR
		var types []string
		seenType := map[uint16]bool{}
		for _, k := range z.keys {
			n := m.nodes[k]
			if !m.authoritative(n.name) {
				continue
			}
			_, isCut := m.cuts[k]
			covered := map[uint16]bool{}
			for _, s := range n.rrsets[zone.TypeRRSIG] {
				if d, ok := s.Data.(zone.RRSIGData); ok {
					covered[d.Covered] = true
				}
			}
			for _, t := range n.order {
				if t == zone.TypeRRSIG || (isCut && t != zone.TypeDS && t != zone.TypeNSEC) {
					continue
				}
				if !covered[t] {
					missing++
					if first == nil {
						first = n.rrsets[t][0]
					}
					if !seenType[t] && len(types) < 8 {
						seenType[t] = true
						types = append(types, zone.TypeString(t))
					}
				}
			}
		}
		if missing > 0 {
			c.add("rrsig-missing", Warning, first, "", "signed zone with %d RRset(s) without RRSIG (types: %s): validating resolvers treat them as bogus", missing, strings.Join(types, ", "))
		}
	}
	if m.signed {
		for _, k := range sortedKeys(m.cuts) {
			n := m.nodes[k]
			if !m.authoritativeCut(n.name) || n.has(zone.TypeDS) {
				continue
			}
			c.add("insecure-delegation", Info, n.rrsets[zone.TypeNS][0], "", "delegation %s has no DS record: the child zone is insecure", n.name)
		}
	}
}

// serialLess implements RFC 1982 serial number arithmetic (also used for
// RRSIG times, RFC 4034 3.1.5).
func serialLess(a, b uint32) bool {
	return a != b && ((a < b && b-a < 1<<31) || (a > b && a-b > 1<<31))
}
