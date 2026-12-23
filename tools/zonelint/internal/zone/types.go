package zone

import (
	"strconv"
	"strings"
)

// Resource record types known by name. Other types are accepted in the
// RFC 3597 TYPEnnn form.
const (
	TypeA          uint16 = 1
	TypeNS         uint16 = 2
	TypeCNAME      uint16 = 5
	TypeSOA        uint16 = 6
	TypePTR        uint16 = 12
	TypeHINFO      uint16 = 13
	TypeMX         uint16 = 15
	TypeTXT        uint16 = 16
	TypeRP         uint16 = 17
	TypeAFSDB      uint16 = 18
	TypeAAAA       uint16 = 28
	TypeLOC        uint16 = 29
	TypeSRV        uint16 = 33
	TypeNAPTR      uint16 = 35
	TypeKX         uint16 = 36
	TypeCERT       uint16 = 37
	TypeDNAME      uint16 = 39
	TypeDS         uint16 = 43
	TypeSSHFP      uint16 = 44
	TypeIPSECKEY   uint16 = 45
	TypeRRSIG      uint16 = 46
	TypeNSEC       uint16 = 47
	TypeDNSKEY     uint16 = 48
	TypeDHCID      uint16 = 49
	TypeNSEC3      uint16 = 50
	TypeNSEC3PARAM uint16 = 51
	TypeTLSA       uint16 = 52
	TypeSMIMEA     uint16 = 53
	TypeCDS        uint16 = 59
	TypeCDNSKEY    uint16 = 60
	TypeOPENPGPKEY uint16 = 61
	TypeCSYNC      uint16 = 62
	TypeZONEMD     uint16 = 63
	TypeSVCB       uint16 = 64
	TypeHTTPS      uint16 = 65
	TypeSPF        uint16 = 99
	TypeURI        uint16 = 256
	TypeCAA        uint16 = 257
)

var typeNames = map[uint16]string{
	TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA", TypePTR: "PTR",
	TypeHINFO: "HINFO", TypeMX: "MX", TypeTXT: "TXT", TypeRP: "RP", TypeAFSDB: "AFSDB",
	TypeAAAA: "AAAA", TypeLOC: "LOC", TypeSRV: "SRV", TypeNAPTR: "NAPTR", TypeKX: "KX",
	TypeCERT: "CERT", TypeDNAME: "DNAME", TypeDS: "DS", TypeSSHFP: "SSHFP",
	TypeIPSECKEY: "IPSECKEY", TypeRRSIG: "RRSIG", TypeNSEC: "NSEC", TypeDNSKEY: "DNSKEY",
	TypeDHCID: "DHCID", TypeNSEC3: "NSEC3", TypeNSEC3PARAM: "NSEC3PARAM", TypeTLSA: "TLSA",
	TypeSMIMEA: "SMIMEA", TypeCDS: "CDS", TypeCDNSKEY: "CDNSKEY", TypeOPENPGPKEY: "OPENPGPKEY",
	TypeCSYNC: "CSYNC", TypeZONEMD: "ZONEMD", TypeSVCB: "SVCB", TypeHTTPS: "HTTPS",
	TypeSPF: "SPF", TypeURI: "URI", TypeCAA: "CAA",
}

var typeByName = func() map[string]uint16 {
	m := make(map[string]uint16, len(typeNames))
	for k, v := range typeNames {
		m[v] = k
	}
	return m
}()

// TypeString returns the mnemonic of a type, or TYPEnnn.
func TypeString(t uint16) string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// ParseType parses a type mnemonic or TYPEnnn (case-insensitive).
func ParseType(s string) (uint16, bool) {
	u := strings.ToUpper(s)
	if t, ok := typeByName[u]; ok {
		return t, true
	}
	if strings.HasPrefix(u, "TYPE") && len(u) > 4 {
		v, err := strconv.ParseUint(u[4:], 10, 16)
		if err == nil {
			return uint16(v), true
		}
	}
	return 0, false
}

// classes accepted in the class field.
var classNames = map[string]bool{"IN": true, "CH": true, "CS": true, "HS": true}

func isClass(s string) (string, bool) {
	u := strings.ToUpper(s)
	if classNames[u] {
		return u, true
	}
	if strings.HasPrefix(u, "CLASS") && len(u) > 5 {
		if _, err := strconv.ParseUint(u[5:], 10, 16); err == nil {
			return u, true
		}
	}
	return "", false
}
