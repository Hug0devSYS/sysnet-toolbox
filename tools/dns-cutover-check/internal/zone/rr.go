package zone

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnsname"
)

// TTLSource says where the TTL of a record came from.
type TTLSource int

// TTL sources.
const (
	TTLExplicit TTLSource = iota // written on the record
	TTLDefault                   // $TTL
	TTLPrevious                  // previous record (no $TTL, RFC 1035)
	TTLSOAMin                    // SOA MINIMUM (SOA without TTL and no $TTL)
)

// RR is one resource record as read from a zone file.
type RR struct {
	Owner     dnsname.Name
	OwnerRel  bool // owner written relative to $ORIGIN
	TTL       uint32
	TTLSource TTLSource
	Class     string
	Type      uint16
	Fields    []string // raw RDATA fields
	Generic   bool     // RFC 3597 \# form (Data is nil)
	Data      any      // parsed RDATA, nil when unknown or generic
	File      string
	Line      int
	Ignore    map[string]bool // check IDs suppressed on this record
	Generated bool            // produced by $GENERATE
}

// Target is a domain name found in RDATA.
type Target struct {
	Name dnsname.Name
	Rel  bool // written relative to $ORIGIN
}

// A or AAAA RDATA.
type AddrData struct{ Addr netip.Addr }

// NameData is the RDATA of NS, CNAME, DNAME and PTR.
type NameData struct{ Target Target }

// MXData is MX RDATA.
type MXData struct {
	Pref   uint16
	Target Target
}

// SRVData is SRV RDATA.
type SRVData struct {
	Priority, Weight, Port uint16
	Target                 Target
}

// SVCBData is the part of SVCB/HTTPS RDATA that zonelint uses.
type SVCBData struct {
	Priority uint16
	Target   Target
}

// SOAData is SOA RDATA.
type SOAData struct {
	MName, RName                            Target
	Serial, Refresh, Retry, Expire, Minimum uint32
}

// TXTData is TXT/SPF RDATA (decoded character-strings).
type TXTData struct{ Strings []string }

// Joined returns the concatenated character-strings.
func (t TXTData) Joined() string { return strings.Join(t.Strings, "") }

// CAAData is CAA RDATA (RFC 8659).
type CAAData struct {
	Flags uint8
	Tag   string
	Value string
}

// RRSIGData is the part of RRSIG RDATA that zonelint uses.
type RRSIGData struct {
	Covered               uint16
	Algorithm, Labels     uint8
	OrigTTL               uint32
	Expiration, Inception uint32
	KeyTag                uint16
	Signer                dnsname.Name
}

// DSData is DS/CDS RDATA.
type DSData struct {
	KeyTag     uint16
	Algorithm  uint8
	DigestType uint8
	Digest     []byte
}

// DNSKEYData is DNSKEY/CDNSKEY RDATA.
type DNSKEYData struct {
	Flags     uint16
	Protocol  uint8
	Algorithm uint8
	Key       []byte
}

// Wire returns the RDATA in wire format.
func (k DNSKEYData) Wire() []byte {
	b := []byte{byte(k.Flags >> 8), byte(k.Flags), k.Protocol, k.Algorithm}
	return append(b, k.Key...)
}

// KeyTag computes the key tag of RFC 4034 appendix B.
func (k DNSKEYData) KeyTag() uint16 {
	w := k.Wire()
	var ac uint32
	for i, b := range w {
		if i&1 == 1 {
			ac += uint32(b)
		} else {
			ac += uint32(b) << 8
		}
	}
	ac += ac >> 16 & 0xffff
	return uint16(ac & 0xffff)
}

// TargetOf returns the domain name a record points to, for the types that
// have one (NS, CNAME, DNAME, PTR, MX, SRV, SVCB, HTTPS).
func (r *RR) TargetOf() (Target, bool) {
	switch d := r.Data.(type) {
	case NameData:
		return d.Target, true
	case MXData:
		return d.Target, true
	case SRVData:
		return d.Target, true
	case SVCBData:
		return d.Target, true
	}
	return Target{}, false
}

// Where returns "file:line".
func (r *RR) Where() string { return fmt.Sprintf("%s:%d", r.File, r.Line) }

// RdataString returns a canonical text form of the RDATA, used to compare
// records (names lowercased, numbers normalised).
func (r *RR) RdataString() string {
	switch d := r.Data.(type) {
	case AddrData:
		return d.Addr.String()
	case NameData:
		return d.Target.Name.Key()
	case MXData:
		return fmt.Sprintf("%d %s", d.Pref, d.Target.Name.Key())
	case SRVData:
		return fmt.Sprintf("%d %d %d %s", d.Priority, d.Weight, d.Port, d.Target.Name.Key())
	case SOAData:
		return fmt.Sprintf("%s %s %d %d %d %d %d", d.MName.Name.Key(), d.RName.Name.Key(), d.Serial, d.Refresh, d.Retry, d.Expire, d.Minimum)
	case TXTData:
		q := make([]string, len(d.Strings))
		for i, s := range d.Strings {
			q[i] = strconv.Quote(s)
		}
		return strings.Join(q, " ")
	case CAAData:
		return fmt.Sprintf("%d %s %q", d.Flags, strings.ToLower(d.Tag), d.Value)
	case DSData:
		return fmt.Sprintf("%d %d %d %X", d.KeyTag, d.Algorithm, d.DigestType, d.Digest)
	case DNSKEYData:
		return fmt.Sprintf("%d %d %d %s", d.Flags, d.Protocol, d.Algorithm, base64.StdEncoding.EncodeToString(d.Key))
	}
	return strings.Join(r.Fields, " ")
}

// String renders the record in zone file form.
func (r *RR) String() string {
	return fmt.Sprintf("%s %d %s %s %s", r.Owner, r.TTL, r.Class, TypeString(r.Type), strings.Join(r.Fields, " "))
}

// parseRdata decodes the RDATA fields of the types zonelint checks. Types
// it does not interpret are kept as raw fields.
func parseRdata(typ uint16, fields []token, origin dnsname.Name) (any, error) {
	f := make([]string, len(fields))
	for i, t := range fields {
		f[i] = t.text
	}
	need := func(n int) error {
		if len(f) != n {
			return fmt.Errorf("%s needs %d RDATA fields, got %d", TypeString(typ), n, len(f))
		}
		return nil
	}
	name := func(s string) (Target, error) {
		n, rel, err := dnsname.Parse(s, origin)
		if err != nil {
			return Target{}, fmt.Errorf("invalid name %q: %v", s, err)
		}
		return Target{n, rel}, nil
	}
	switch typ {
	case TypeA, TypeAAAA:
		if err := need(1); err != nil {
			return nil, err
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("invalid address %q", f[0])
		}
		if typ == TypeA && !a.Is4() {
			return nil, fmt.Errorf("A record needs an IPv4 address, got %q", f[0])
		}
		if typ == TypeAAAA && !a.Is6() {
			return nil, fmt.Errorf("AAAA record needs an IPv6 address, got %q", f[0])
		}
		return AddrData{a}, nil
	case TypeNS, TypeCNAME, TypeDNAME, TypePTR:
		if err := need(1); err != nil {
			return nil, err
		}
		t, err := name(f[0])
		if err != nil {
			return nil, err
		}
		return NameData{t}, nil
	case TypeMX:
		if err := need(2); err != nil {
			return nil, err
		}
		p, err := u16(f[0])
		if err != nil {
			return nil, err
		}
		t, err := name(f[1])
		if err != nil {
			return nil, err
		}
		return MXData{p, t}, nil
	case TypeSRV:
		if err := need(4); err != nil {
			return nil, err
		}
		var v [3]uint16
		for i := 0; i < 3; i++ {
			x, err := u16(f[i])
			if err != nil {
				return nil, err
			}
			v[i] = x
		}
		t, err := name(f[3])
		if err != nil {
			return nil, err
		}
		return SRVData{v[0], v[1], v[2], t}, nil
	case TypeSVCB, TypeHTTPS:
		if len(f) < 2 {
			return nil, fmt.Errorf("%s needs a priority and a target", TypeString(typ))
		}
		p, err := u16(f[0])
		if err != nil {
			return nil, err
		}
		t, err := name(f[1])
		if err != nil {
			return nil, err
		}
		return SVCBData{p, t}, nil
	case TypeSOA:
		if err := need(7); err != nil {
			return nil, err
		}
		m, err := name(f[0])
		if err != nil {
			return nil, err
		}
		rn, err := name(f[1])
		if err != nil {
			return nil, err
		}
		serial, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid SOA serial %q", f[2])
		}
		var t [4]uint32
		for i := 0; i < 4; i++ {
			v, err := ParseTTL(f[3+i])
			if err != nil {
				return nil, fmt.Errorf("invalid SOA timer %q", f[3+i])
			}
			t[i] = v
		}
		return SOAData{m, rn, uint32(serial), t[0], t[1], t[2], t[3]}, nil
	case TypeTXT, TypeSPF:
		if len(f) == 0 {
			return nil, errors.New("TXT needs at least one character-string")
		}
		out := make([]string, len(f))
		for i, s := range f {
			d, err := decodeCharString(s)
			if err != nil {
				return nil, err
			}
			out[i] = d
		}
		return TXTData{out}, nil
	case TypeCAA:
		if err := need(3); err != nil {
			return nil, err
		}
		fl, err := strconv.ParseUint(f[0], 10, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid CAA flags %q", f[0])
		}
		v, err := decodeCharString(f[2])
		if err != nil {
			return nil, err
		}
		return CAAData{uint8(fl), f[1], v}, nil
	case TypeDS, TypeCDS:
		if len(f) < 4 {
			return nil, errors.New("DS needs key tag, algorithm, digest type and digest")
		}
		kt, err := u16(f[0])
		if err != nil {
			return nil, err
		}
		alg, err := u8(f[1])
		if err != nil {
			return nil, err
		}
		dt, err := u8(f[2])
		if err != nil {
			return nil, err
		}
		dg, err := hex.DecodeString(strings.Join(f[3:], ""))
		if err != nil {
			return nil, errors.New("invalid DS digest (not hexadecimal)")
		}
		return DSData{kt, alg, dt, dg}, nil
	case TypeDNSKEY, TypeCDNSKEY:
		if len(f) < 4 {
			return nil, errors.New("DNSKEY needs flags, protocol, algorithm and key")
		}
		fl, err := u16(f[0])
		if err != nil {
			return nil, err
		}
		pr, err := u8(f[1])
		if err != nil {
			return nil, err
		}
		alg, err := u8(f[2])
		if err != nil {
			return nil, err
		}
		key, err := base64.StdEncoding.DecodeString(strings.Join(f[3:], ""))
		if err != nil {
			return nil, errors.New("invalid DNSKEY public key (not base64)")
		}
		return DNSKEYData{fl, pr, alg, key}, nil
	case TypeRRSIG:
		if len(f) < 9 {
			return nil, errors.New("RRSIG needs at least 9 fields")
		}
		cov, ok := ParseType(f[0])
		if !ok {
			return nil, fmt.Errorf("invalid RRSIG type covered %q", f[0])
		}
		alg, err := u8(f[1])
		if err != nil {
			return nil, err
		}
		lab, err := u8(f[2])
		if err != nil {
			return nil, err
		}
		ottl, err := strconv.ParseUint(f[3], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid RRSIG original TTL %q", f[3])
		}
		exp, err := sigTime(f[4])
		if err != nil {
			return nil, err
		}
		inc, err := sigTime(f[5])
		if err != nil {
			return nil, err
		}
		kt, err := u16(f[6])
		if err != nil {
			return nil, err
		}
		signer, err := name(f[7])
		if err != nil {
			return nil, err
		}
		return RRSIGData{cov, alg, lab, uint32(ottl), exp, inc, kt, signer.Name}, nil
	}
	return nil, nil
}

func u16(s string) (uint16, error) {
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid 16-bit value %q", s)
	}
	return uint16(v), nil
}

func u8(s string) (uint8, error) {
	v, err := strconv.ParseUint(s, 10, 8)
	if err != nil {
		return 0, fmt.Errorf("invalid 8-bit value %q", s)
	}
	return uint8(v), nil
}

// sigTime parses an RRSIG time: YYYYMMDDHHmmSS (UTC) or seconds since the
// epoch (RFC 4034 3.2).
func sigTime(s string) (uint32, error) {
	if len(s) == 14 && isAllDigits(s) {
		t, err := time.Parse("20060102150405", s)
		if err != nil {
			return 0, fmt.Errorf("invalid RRSIG time %q", s)
		}
		return uint32(t.Unix()), nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid RRSIG time %q", s)
	}
	return uint32(v), nil
}

// decodeCharString decodes the \X and \DDD escapes of a character-string
// and enforces the 255-octet limit.
func decodeCharString(s string) (string, error) {
	var b []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			b = append(b, c)
			continue
		}
		if i+1 >= len(s) {
			return "", errors.New("dangling backslash in character-string")
		}
		if isDigitByte(s[i+1]) {
			if i+3 >= len(s) || !isDigitByte(s[i+2]) || !isDigitByte(s[i+3]) {
				return "", errors.New("invalid \\DDD escape in character-string")
			}
			v := int(s[i+1]-'0')*100 + int(s[i+2]-'0')*10 + int(s[i+3]-'0')
			if v > 255 {
				return "", errors.New("invalid \\DDD escape in character-string")
			}
			b = append(b, byte(v))
			i += 3
			continue
		}
		b = append(b, s[i+1])
		i++
	}
	if len(b) > 255 {
		return "", fmt.Errorf("character-string of %d octets exceeds 255 (split it into several quoted strings)", len(b))
	}
	return string(b), nil
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }
