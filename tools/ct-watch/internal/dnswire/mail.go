package dnswire

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// MX is a mail exchanger record (RFC 1035 section 3.3.9).
type MX struct {
	Preference uint16
	Host       string
}

// TXT is a text record: one or more character-strings (RFC 1035 3.3.14).
type TXT struct{ Strings []string }

// Joined returns the character-strings concatenated without separator,
// which is how SPF (RFC 7208 3.3), DKIM (RFC 6376 3.6.2.2), DMARC, MTA-STS
// and TLS-RPT records are interpreted.
func (r *TXT) Joined() string { return strings.Join(r.Strings, "") }

// TLSA is a DANE certificate association record (RFC 6698 section 2).
type TLSA struct {
	Usage        uint8
	Selector     uint8
	MatchingType uint8
	Data         []byte
}

func (r *MX) pack(b []byte, c bool) ([]byte, error) {
	b = binary.BigEndian.AppendUint16(b, r.Preference)
	return appendName(b, r.Host, c)
}

func (r *MX) String() string { return fmt.Sprintf("%d %s", r.Preference, r.Host) }

func (r *TXT) pack(b []byte, _ bool) ([]byte, error) {
	if len(r.Strings) == 0 {
		return append(b, 0), nil
	}
	for _, s := range r.Strings {
		if len(s) > 255 {
			return nil, errors.New("dnswire: TXT character-string longer than 255 octets")
		}
		b = append(b, byte(len(s)))
		b = append(b, s...)
	}
	return b, nil
}

func (r *TXT) String() string {
	parts := make([]string, len(r.Strings))
	for i, s := range r.Strings {
		parts[i] = strconv.Quote(s)
	}
	return strings.Join(parts, " ")
}

func (r *TLSA) pack(b []byte, _ bool) ([]byte, error) {
	b = append(b, r.Usage, r.Selector, r.MatchingType)
	return append(b, r.Data...), nil
}

func (r *TLSA) String() string {
	return fmt.Sprintf("%d %d %d %s", r.Usage, r.Selector, r.MatchingType, hex.EncodeToString(r.Data))
}

func readMX(msg []byte, off, end int) (RData, error) {
	if end-off < 3 {
		return nil, errors.New("bad MX length")
	}
	pref := binary.BigEndian.Uint16(msg[off:])
	host, n, err := readName(msg, off+2)
	if err != nil {
		return nil, err
	}
	if n != end {
		return nil, errors.New("trailing RDATA")
	}
	return &MX{Preference: pref, Host: host}, nil
}

func readTXT(rd []byte) (RData, error) {
	if len(rd) == 0 {
		return nil, errors.New("empty TXT RDATA")
	}
	var out []string
	for i := 0; i < len(rd); {
		l := int(rd[i])
		if i+1+l > len(rd) {
			return nil, errors.New("TXT character-string overruns RDATA")
		}
		out = append(out, string(rd[i+1:i+1+l]))
		i += 1 + l
	}
	return &TXT{Strings: out}, nil
}

func readTLSA(rd []byte) (RData, error) {
	if len(rd) < 3 {
		return nil, errors.New("bad TLSA length")
	}
	return &TLSA{Usage: rd[0], Selector: rd[1], MatchingType: rd[2], Data: append([]byte(nil), rd[3:]...)}, nil
}
