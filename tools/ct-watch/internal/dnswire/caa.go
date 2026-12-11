package dnswire

import (
	"errors"
	"fmt"
	"strconv"
)

// TypeCAA is the Certification Authority Authorization record type
// (RFC 8659).
const TypeCAA Type = 257

func init() { typeNames[TypeCAA] = "CAA" }

// CAA is a Certification Authority Authorization record (RFC 8659
// section 4.1): a flags octet, a property tag and its value.
type CAA struct {
	Flags uint8
	Tag   string
	Value string
}

// Critical reports whether the issuer-critical flag (bit 0, value 128)
// is set.
func (r *CAA) Critical() bool { return r.Flags&0x80 != 0 }

func (r *CAA) pack(b []byte, _ bool) ([]byte, error) {
	if len(r.Tag) == 0 || len(r.Tag) > 255 {
		return nil, errors.New("dnswire: CAA tag length must be 1-255")
	}
	b = append(b, r.Flags, byte(len(r.Tag)))
	b = append(b, r.Tag...)
	return append(b, r.Value...), nil
}

func (r *CAA) String() string {
	return fmt.Sprintf("%d %s %s", r.Flags, r.Tag, strconv.Quote(r.Value))
}

func readCAA(rd []byte) (RData, error) {
	if len(rd) < 2 {
		return nil, errors.New("bad CAA length")
	}
	tl := int(rd[1])
	if tl == 0 || 2+tl > len(rd) {
		return nil, errors.New("bad CAA tag length")
	}
	return &CAA{Flags: rd[0], Tag: string(rd[2 : 2+tl]), Value: string(rd[2+tl:])}, nil
}
