package lint

import (
	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/dnsname"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/zonelint/internal/zone"
)

// node holds the records of one owner name.
type node struct {
	name   dnsname.Name
	rrsets map[uint16][]*zone.RR
	order  []uint16
}

func (n *node) has(t uint16) bool { return len(n.rrsets[t]) > 0 }

// model indexes the in-zone records of one zone.
type model struct {
	origin dnsname.Name
	nodes  map[string]*node
	// exists holds every owner name and its ancestors up to the origin
	// (empty non-terminals exist, RFC 4592 2.2.2).
	exists map[string]bool
	cuts   map[string]dnsname.Name // delegation points (NS below the apex)
	dnames map[string]dnsname.Name
	apex   *node
	signed bool // DNSKEY at the apex
	hasSig bool // at least one RRSIG
	inZone []*zone.RR
}

func buildModel(origin dnsname.Name, rrs []*zone.RR) *model {
	m := &model{origin: origin, nodes: map[string]*node{}, exists: map[string]bool{},
		cuts: map[string]dnsname.Name{}, dnames: map[string]dnsname.Name{}}
	for _, rr := range rrs {
		if !rr.Owner.IsSubdomainOf(origin) {
			continue
		}
		m.inZone = append(m.inZone, rr)
		k := rr.Owner.Key()
		n := m.nodes[k]
		if n == nil {
			n = &node{name: rr.Owner, rrsets: map[uint16][]*zone.RR{}}
			m.nodes[k] = n
			for a := rr.Owner; ; a = a.Parent() {
				if m.exists[a.Key()] {
					break
				}
				m.exists[a.Key()] = true
				if a.Equal(origin) || a.IsRoot() {
					break
				}
			}
		}
		if _, ok := n.rrsets[rr.Type]; !ok {
			n.order = append(n.order, rr.Type)
		}
		n.rrsets[rr.Type] = append(n.rrsets[rr.Type], rr)
		if rr.Type == zone.TypeRRSIG {
			m.hasSig = true
		}
	}
	m.apex = m.nodes[origin.Key()]
	if m.apex != nil && m.apex.has(zone.TypeDNSKEY) {
		m.signed = true
	}
	for k, n := range m.nodes {
		if n.has(zone.TypeNS) && !n.name.Equal(origin) {
			m.cuts[k] = n.name
		}
		if n.has(zone.TypeDNAME) {
			m.dnames[k] = n.name
		}
	}
	return m
}

// cutFor returns the delegation point closest to the apex that n is at or
// below.
func (m *model) cutFor(n dnsname.Name) (cut dnsname.Name, at, found bool) {
	base := m.origin.NumLabels()
	for k := base + 1; k <= n.NumLabels(); k++ {
		a := n.Ancestor(k)
		if c, ok := m.cuts[a.Key()]; ok {
			return c, k == n.NumLabels(), true
		}
	}
	return dnsname.Name{}, false, false
}

// belowDNAME reports whether n is strictly below a DNAME owner.
func (m *model) belowDNAME(n dnsname.Name) (dnsname.Name, bool) {
	base := m.origin.NumLabels()
	for k := base; k < n.NumLabels(); k++ {
		a := n.Ancestor(k)
		if d, ok := m.dnames[a.Key()]; ok {
			return d, true
		}
	}
	return dnsname.Name{}, false
}

// authoritative reports whether data at n is served authoritatively: in the
// zone, not below a delegation point and not below a DNAME.
func (m *model) authoritative(n dnsname.Name) bool {
	if !n.IsSubdomainOf(m.origin) {
		return false
	}
	if _, at, found := m.cutFor(n); found && !at {
		return false
	}
	if _, found := m.belowDNAME(n); found {
		return false
	}
	return true
}

// lookupResult describes what a query for a name would find in the zone.
type lookupResult int

const (
	lookupOutside   lookupResult = iota // not in this zone
	lookupDelegated                     // at or below a delegation point
	lookupDNAME                         // rewritten by a DNAME
	lookupExists                        // the node exists (maybe empty non-terminal)
	lookupWildcard                      // synthesised from a wildcard
	lookupNXDOMAIN
)

// lookup resolves n inside the zone, applying wildcard synthesis
// (RFC 4592: the source of synthesis is "*." + the closest encloser).
func (m *model) lookup(n dnsname.Name) (lookupResult, *node) {
	if !n.IsSubdomainOf(m.origin) {
		return lookupOutside, nil
	}
	if _, _, found := m.cutFor(n); found {
		if nd := m.nodes[n.Key()]; nd != nil && nd.has(zone.TypeNS) {
			return lookupDelegated, nd
		}
		return lookupDelegated, nil
	}
	if _, found := m.belowDNAME(n); found {
		return lookupDNAME, nil
	}
	if m.exists[n.Key()] {
		return lookupExists, m.nodes[n.Key()]
	}
	// Closest encloser: the longest existing ancestor.
	for k := n.NumLabels() - 1; k >= m.origin.NumLabels(); k-- {
		a := n.Ancestor(k)
		if !m.exists[a.Key()] {
			continue
		}
		w, err := a.Child("*")
		if err == nil {
			if nd := m.nodes[w.Key()]; nd != nil {
				return lookupWildcard, nd
			}
		}
		break
	}
	return lookupNXDOMAIN, nil
}

// addressesOf returns the A/AAAA records found for n (wildcards applied).
func (m *model) addressesOf(n dnsname.Name) []*zone.RR {
	_, nd := m.lookup(n)
	if nd == nil {
		return nil
	}
	return append(append([]*zone.RR(nil), nd.rrsets[zone.TypeA]...), nd.rrsets[zone.TypeAAAA]...)
}
