// Package cutover compares what the current (old) and the future (new)
// authoritative servers of a zone answer, and reports what would break for
// clients when the delegation is switched to the new servers.
package cutover

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/transport"
)

// Kind classifies an answer for comparison.
type Kind string

// Answer kinds.
const (
	KindError    Kind = "error"    // no usable response (timeout, network, malformed)
	KindRefused  Kind = "refused"  // REFUSED, NOTAUTH, NOTIMP: the zone is not served
	KindServFail Kind = "servfail" // SERVFAIL or another unexpected rcode
	KindLame     Kind = "lame"     // NOERROR/NXDOMAIN without the AA bit and no referral
	KindNXDomain Kind = "nxdomain"
	KindNoData   Kind = "nodata"
	KindData     Kind = "data"
	KindCNAME    Kind = "cname"    // the name is an alias (CNAME answer to another type)
	KindReferral Kind = "referral" // delegation to a child zone
)

// Usable reports whether the server answered for the zone at all.
func (k Kind) Usable() bool {
	switch k {
	case KindError, KindRefused, KindServFail, KindLame:
		return false
	}
	return true
}

// Positive reports whether the answer carries records.
func (k Kind) Positive() bool { return k == KindData || k == KindCNAME || k == KindReferral }

// Answer is one server's response to one query, reduced to what matters
// for the comparison.
type Answer struct {
	Server string `json:"server"`
	Kind   Kind   `json:"kind"`
	Rcode  string `json:"rcode,omitempty"`
	Error  string `json:"error,omitempty"`
	// Unreachable is set when the local host has no route to the server's
	// address family (typically IPv6 on an IPv4-only host).
	Unreachable bool         `json:"-"`
	TTL         uint32       `json:"ttl,omitempty"`
	Data        []string     `json:"data,omitempty"`
	RRs         []dnswire.RR `json:"-"`
	// Sigs holds the RRSIGs covering RRs (DO queries only).
	Sigs []dnswire.RR `json:"-"`
}

// Key identifies the answer content: two answers with the same key are
// equivalent for clients (TTL aside).
func (a *Answer) Key() string {
	return string(a.Kind) + "|" + strings.Join(a.Data, "\n")
}

// Classify reduces a response to an Answer. qname must be canonical.
func Classify(server string, qname string, qtype dnswire.Type, resp *dnswire.Msg, err error) *Answer {
	a := &Answer{Server: server}
	if err != nil {
		a.Kind, a.Error = KindError, err.Error()
		a.Unreachable = transport.IsNetworkUnreachable(err)
		return a
	}
	a.Rcode = dnswire.RcodeString(resp.Rcode)
	switch resp.Rcode {
	case dnswire.RcodeSuccess, dnswire.RcodeNXDomain:
	case dnswire.RcodeRefused, dnswire.RcodeNotAuth, dnswire.RcodeNotImp:
		a.Kind = KindRefused
		return a
	default:
		a.Kind = KindServFail
		return a
	}
	var rrs, cnames, sigs []dnswire.RR
	for _, rr := range resp.Answer {
		if !dnswire.EqualNames(rr.Name, qname) {
			continue // chased CNAME targets, out of scope for this query
		}
		switch {
		case rr.Type == qtype:
			rrs = append(rrs, rr)
		case rr.Type == dnswire.TypeCNAME:
			cnames = append(cnames, rr)
		case rr.Type == dnswire.TypeRRSIG:
			sigs = append(sigs, rr)
		}
	}
	switch {
	case len(rrs) > 0:
		a.Kind = KindData
	case len(cnames) > 0:
		a.Kind, rrs = KindCNAME, cnames
	default:
		// Referral: NS records for an ancestor-or-self of qname in the
		// authority section, without AA.
		if !resp.Authoritative {
			for _, rr := range resp.Authority {
				if rr.Type == dnswire.TypeNS && dnswire.IsSubdomain(qname, rr.Name) && rr.Name != "." {
					rrs = append(rrs, rr)
				}
			}
			if len(rrs) > 0 {
				a.Kind = KindReferral
				break
			}
			a.Kind = KindLame
			return a
		}
		if resp.Rcode == dnswire.RcodeNXDomain {
			a.Kind = KindNXDomain
		} else {
			a.Kind = KindNoData
		}
		return a
	}
	if a.Kind != KindReferral && !resp.Authoritative {
		a.Kind = KindLame
		return a
	}
	a.RRs = rrs
	for _, s := range sigs {
		if sig, ok := s.Data.(*dnswire.RRSIG); ok && sig.TypeCovered == rrs[0].Type {
			a.Sigs = append(a.Sigs, s)
		}
	}
	a.TTL = rrs[0].TTL
	for _, rr := range rrs {
		if rr.TTL < a.TTL {
			a.TTL = rr.TTL
		}
	}
	a.Data = rdataSet(rrs)
	return a
}

// rdataSet returns the sorted, de-duplicated presentation of the RDATA of
// rrs, case-folded where names are embedded. For a referral the owner is
// prepended so that delegations at different cuts do not compare equal.
func rdataSet(rrs []dnswire.RR) []string {
	seen := map[string]bool{}
	var out []string
	for _, rr := range rrs {
		s := rdataString(rr)
		if rr.Type == dnswire.TypeNS {
			s = dnswire.CanonicalName(rr.Name) + " NS " + s
		} else if rr.Type == dnswire.TypeCNAME {
			s = "CNAME " + s
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func rdataString(rr dnswire.RR) string {
	switch d := rr.Data.(type) {
	case *dnswire.Unknown:
		return fmt.Sprintf("\\# %d %s", len(d.Raw), hex.EncodeToString(d.Raw))
	case *dnswire.NS:
		return dnswire.CanonicalName(d.Host)
	case *dnswire.CNAME:
		return dnswire.CanonicalName(d.Target)
	case *dnswire.PTR:
		return dnswire.CanonicalName(d.Target)
	case *dnswire.DNAME:
		return dnswire.CanonicalName(d.Target)
	case *dnswire.MX:
		return fmt.Sprintf("%d %s", d.Preference, dnswire.CanonicalName(d.Host))
	case *dnswire.SRV:
		return fmt.Sprintf("%d %d %d %s", d.Priority, d.Weight, d.Port, dnswire.CanonicalName(d.Target))
	case nil:
		return ""
	default:
		return d.String()
	}
}
