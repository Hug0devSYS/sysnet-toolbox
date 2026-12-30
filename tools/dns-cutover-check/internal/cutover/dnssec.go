package cutover

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnssec"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
)

func keysOf(a *Answer) []*dnswire.DNSKEY {
	if a == nil || a.Kind != KindData {
		return nil
	}
	var out []*dnswire.DNSKEY
	for _, rr := range a.RRs {
		if k, ok := rr.Data.(*dnswire.DNSKEY); ok {
			out = append(out, k)
		}
	}
	return out
}

func keyID(k *dnswire.DNSKEY) string {
	role := "ZSK"
	if k.Flags&dnssec.FlagSEP != 0 {
		role = "KSK"
	}
	return fmt.Sprintf("%s %d/%s", role, dnssec.KeyTag(k), dnssec.AlgorithmName(k.Algorithm))
}

// verifyWith checks that some RRSIG over rrs validates with one of keys.
// It returns the key tags that produced a valid signature, and the last
// error when none did.
func verifyWith(rrs, sigs []dnswire.RR, keys []*dnswire.DNSKEY, now time.Time) (map[uint16]bool, error) {
	ok := map[uint16]bool{}
	var last error = fmt.Errorf("no RRSIG")
	for _, s := range sigs {
		sig, isSig := s.Data.(*dnswire.RRSIG)
		if !isSig {
			continue
		}
		matched := false
		for _, k := range keys {
			if dnssec.KeyTag(k) != sig.KeyTag || k.Algorithm != sig.Algorithm {
				continue
			}
			matched = true
			if !dnssec.Supported(k.Algorithm) {
				last = fmt.Errorf("algorithm %s not supported by this tool", dnssec.AlgorithmName(k.Algorithm))
				continue
			}
			if err := dnssec.Verify(rrs, sig, k, now); err != nil {
				last = fmt.Errorf("RRSIG by key %d: %v", sig.KeyTag, err)
				continue
			}
			ok[sig.KeyTag] = true
		}
		if !matched && len(ok) == 0 {
			last = fmt.Errorf("RRSIG by key %d, which is not in the DNSKEY RRset", sig.KeyTag)
		}
	}
	if len(ok) > 0 {
		return ok, nil
	}
	return nil, last
}

// signerTags returns the key tags of the RRSIGs in sigs.
func signerTags(sigs []dnswire.RR) []uint16 {
	var out []uint16
	for _, s := range sigs {
		if sig, ok := s.Data.(*dnswire.RRSIG); ok {
			out = append(out, sig.KeyTag)
		}
	}
	return out
}

func hasTag(keys []*dnswire.DNSKEY, tag uint16) bool {
	for _, k := range keys {
		if dnssec.KeyTag(k) == tag {
			return true
		}
	}
	return false
}

// dnssecFindings analyses the DNSSEC side of the transition.
func dnssecFindings(zone string, d *Delegation, ap apexResult, now time.Time) []Finding {
	var out []Finding
	var oldKeys []*dnswire.DNSKEY
	var oldSOA *Answer
	if len(ap.oldOK) > 0 {
		oldKeys = keysOf(ap.dnskey[ap.oldOK[0].Label])
		oldSOA = ap.soa[ap.oldOK[0].Label]
	}
	dsKnown := d != nil && d.DSKnown
	var ds []*dnswire.DS
	if dsKnown {
		ds = d.dsRecs
	}
	base := Finding{Name: zone, Type: "DNSKEY"}
	add := func(check, server, msg string, oldv, newv []string) {
		f := base
		f.Check, f.Severity, f.Server, f.Message, f.Old, f.New = check, SeverityOf(check), server, msg, oldv, newv
		out = append(out, f)
	}
	ids := func(keys []*dnswire.DNSKEY) []string {
		var s []string
		for _, k := range keys {
			s = append(s, keyID(k))
		}
		sort.Strings(s)
		return s
	}
	var dsText []string
	for _, x := range ds {
		dsText = append(dsText, x.String())
	}
	reportedPublish := false
	for _, s := range ap.newOK {
		keyAns := ap.dnskey[s.Label]
		keys := keysOf(keyAns)
		soa := ap.soa[s.Label]
		if len(ds) > 0 && len(keys) == 0 {
			add("dnssec-new-unsigned", s.Label, fmt.Sprintf("the parent publishes %d DS record(s) but this server serves no DNSKEY: validating resolvers will answer SERVFAIL for the whole zone after the switch. Either sign the zone at the new provider (multi-signer transition, RFC 8901) or remove the DS at the parent and wait for its TTL (%s) before switching", len(ds), humanTTL(d.DSTTL)), dsText, nil)
			continue
		}
		if len(keys) == 0 {
			if len(oldKeys) > 0 && dsKnown {
				add("dnssec-going-unsigned", s.Label, "the old servers sign the zone, this server does not; with no DS at the parent the zone simply becomes unsigned", ids(oldKeys), nil)
			}
			continue
		}
		// Self-consistency: the DNSKEY RRset and the SOA must validate.
		var signer map[uint16]bool
		var dnskeyErr error
		if signer, dnskeyErr = verifyWith(keyAns.RRs, keyAns.Sigs, keys, now); dnskeyErr != nil {
			add("dnssec-new-bogus", s.Label, "the DNSKEY RRset does not validate: "+dnskeyErr.Error(), nil, ids(keys))
		}
		if _, err := verifyWith(soa.RRs, soa.Sigs, keys, now); err != nil {
			f := base
			f.Type = "SOA"
			f.Check, f.Severity, f.Server = "dnssec-new-bogus", Critical, s.Label
			f.Message = "the SOA signature does not validate: " + err.Error()
			out = append(out, f)
		}
		if len(ds) > 0 {
			var matchedBy []string
			for _, x := range ds {
				for _, k := range keys {
					if m, err := dnssec.MatchDS(zone, x, k); err == nil && m {
						if dnskeyErr == nil && !signer[dnssec.KeyTag(k)] {
							continue // DS matches a key that does not sign the DNSKEY RRset
						}
						matchedBy = append(matchedBy, keyID(k))
					}
				}
			}
			if len(matchedBy) == 0 {
				add("dnssec-ds-mismatch", s.Label, fmt.Sprintf("no DS at the parent matches a DNSKEY of this server that signs the DNSKEY RRset: the chain of trust breaks after the switch. Add the new provider's KSK as DS (and wait for the DS TTL, %s) before switching, or import the current KSK at the new provider", humanTTL(d.DSTTL)), dsText, ids(keys))
			}
		} else if dsKnown && !reportedPublish {
			reportedPublish = true
			var recs []string
			for _, k := range keys {
				if k.Flags&dnssec.FlagSEP == 0 && hasSEP(keys) {
					continue
				}
				if x, err := dnssec.ComputeDS(zone, k, 2); err == nil {
					recs = append(recs, zone+" IN DS "+x.String())
				}
			}
			add("dnssec-ds-to-publish", s.Label, "the new provider signs the zone but the parent has no DS: once the switch is complete, publish these DS records at the registrar to enable validation", nil, recs)
		}
		// Multi-signer: resolvers may hold one provider's DNSKEY RRset in
		// cache while receiving the other provider's signatures.
		if len(ds) > 0 && len(oldKeys) > 0 && oldSOA != nil && !sameKeys(oldKeys, keys) {
			var missingInOld, missingInNew []string
			for _, t := range signerTags(soa.Sigs) {
				if !hasTag(oldKeys, t) {
					missingInOld = append(missingInOld, fmt.Sprint(t))
				}
			}
			for _, t := range signerTags(oldSOA.Sigs) {
				if !hasTag(keys, t) {
					missingInNew = append(missingInNew, fmt.Sprint(t))
				}
			}
			ttl := uint32(0)
			if ka := ap.dnskey[ap.oldOK[0].Label]; ka != nil {
				ttl = ka.TTL
			}
			if len(missingInOld) > 0 {
				add("dnssec-not-cross-signed", s.Label, fmt.Sprintf("the new provider signs with key(s) %s, absent from the old provider's DNSKEY RRset: resolvers that cached the old DNSKEY RRset (TTL %s) fail to validate new answers. Publish the new ZSK at the old provider (RFC 8901 model 2) and wait one DNSKEY TTL before switching", strings.Join(missingInOld, ","), humanTTL(ttl)), ids(oldKeys), ids(keys))
			}
			if len(missingInNew) > 0 {
				add("dnssec-not-cross-signed", s.Label, fmt.Sprintf("the old provider signs with key(s) %s, absent from the new provider's DNSKEY RRset: resolvers that fetch the new DNSKEY RRset while caching old signatures fail validation. Import the old ZSK at the new provider", strings.Join(missingInNew, ",")), ids(oldKeys), ids(keys))
			}
		}
	}
	return out
}

func hasSEP(keys []*dnswire.DNSKEY) bool {
	for _, k := range keys {
		if k.Flags&dnssec.FlagSEP != 0 {
			return true
		}
	}
	return false
}

func sameKeys(a, b []*dnswire.DNSKEY) bool {
	set := func(ks []*dnswire.DNSKEY) map[string]bool {
		m := map[string]bool{}
		for _, k := range ks {
			m[fmt.Sprintf("%d %d %d %x", k.Flags, k.Protocol, k.Algorithm, k.PublicKey)] = true
		}
		return m
	}
	ma, mb := set(a), set(b)
	if len(ma) != len(mb) {
		return false
	}
	for k := range ma {
		if !mb[k] {
			return false
		}
	}
	return true
}
