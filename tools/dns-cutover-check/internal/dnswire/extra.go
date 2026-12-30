package dnswire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Record types whose RDATA embeds domain names. They are decoded so that
// two servers' answers compare equal whatever name compression and letter
// case each server used (RFC 3597 section 4 lets PTR use compression, and
// real servers also compress SRV and DNAME targets).
const (
	TypePTR   Type = 12
	TypeSRV   Type = 33
	TypeDNAME Type = 39
	TypeAXFR  Type = 252
)

func init() {
	typeNames[TypePTR] = "PTR"
	typeNames[TypeSRV] = "SRV"
	typeNames[TypeDNAME] = "DNAME"
	typeNames[TypeAXFR] = "AXFR"
}

// PTR is a domain name pointer (RFC 1035 section 3.3.12).
type PTR struct{ Target string }

// DNAME is a non-terminal redirection (RFC 6672).
type DNAME struct{ Target string }

// SRV is a service locator (RFC 2782).
type SRV struct {
	Priority, Weight, Port uint16
	Target                 string
}

func (r *PTR) pack(b []byte, c bool) ([]byte, error) { return appendName(b, r.Target, c) }
func (r *PTR) String() string                        { return r.Target }

// DNAME targets are lowercased in canonical form (RFC 4034 section 6.2).
func (r *DNAME) pack(b []byte, c bool) ([]byte, error) { return appendName(b, r.Target, c) }
func (r *DNAME) String() string                        { return r.Target }

func (r *SRV) pack(b []byte, c bool) ([]byte, error) {
	b = binary.BigEndian.AppendUint16(b, r.Priority)
	b = binary.BigEndian.AppendUint16(b, r.Weight)
	b = binary.BigEndian.AppendUint16(b, r.Port)
	return appendName(b, r.Target, c)
}

func (r *SRV) String() string {
	return fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, r.Target)
}

func readSingleName(msg []byte, off, end int) (string, error) {
	name, n, err := readName(msg, off)
	if err != nil {
		return "", err
	}
	if n != end {
		return "", errors.New("trailing RDATA")
	}
	return name, nil
}

func readExtra(msg []byte, off, end int, t Type) (RData, bool, error) {
	switch t {
	case TypePTR:
		n, err := readSingleName(msg, off, end)
		return &PTR{Target: n}, true, err
	case TypeDNAME:
		n, err := readSingleName(msg, off, end)
		return &DNAME{Target: n}, true, err
	case TypeSRV:
		if end-off < 7 {
			return nil, true, errors.New("bad SRV length")
		}
		v := func(i int) uint16 { return binary.BigEndian.Uint16(msg[off+2*i:]) }
		n, err := readSingleName(msg, off+6, end)
		return &SRV{Priority: v(0), Weight: v(1), Port: v(2), Target: n}, true, err
	}
	return nil, false, nil
}
