// Package probe sends TTL-limited probes along one fixed flow.
//
// A flow is one transport 5-tuple that stays identical for every probe sent
// on it, whatever the TTL or the packet size (Paris traceroute principle):
// per-flow load balancers (ECMP, LAG hashing) therefore keep every probe of
// a flow on the same member, and different flows explore the different
// members.
//
// The Linux implementation needs no privileges. A flow is one connected UDP
// socket (fixed source and destination ports; the target answers with ICMP
// port unreachable) or one unprivileged ICMP "ping" socket (fixed echo
// identifier, and a payload word that keeps the ICMP checksum constant for
// balancers that hash on it). IP_RECVERR delivers ICMP time exceeded,
// fragmentation needed / packet too big and unreachable messages on the
// socket error queue together with the address of the router that sent
// them, as tracepath does. IP_PMTUDISC_PROBE sets the Don't Fragment bit
// (IPv4) or disables local fragmentation (IPv6) and ignores the kernel's
// cached path MTU so probe sizes are exact.
//
// The socket error-queue code is derived from pmtud-probe's probe engine
// (same repository), extended with per-probe TTLs and long-lived flows.
package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// Method selects the probe transport.
type Method string

// Probe methods.
const (
	MethodUDP  Method = "udp"  // UDP datagram to a (normally closed) port
	MethodICMP Method = "icmp" // ICMP echo request through a ping socket
)

// Outcome classifies what happened to one probe.
type Outcome int

// Probe outcomes.
const (
	// Reply: the probe reached the target (echo reply, port unreachable
	// from the target itself, or a UDP answer).
	Reply Outcome = iota
	// TimeExceeded: the TTL / hop limit expired at a router (Result.From).
	TimeExceeded
	// TooBig: ICMP fragmentation needed / ICMPv6 packet too big;
	// Result.MTU carries the advertised MTU (0 if the router gave none).
	TooBig
	// LocalTooBig: the local stack refused the datagram (route/interface MTU).
	LocalTooBig
	// Unreachable: another ICMP error (administratively prohibited, network
	// or host unreachable...) or a local send error.
	Unreachable
	// Timeout: nothing came back before the deadline.
	Timeout
)

var outcomeNames = [...]string{"reply", "time-exceeded", "too-big", "local-too-big", "unreachable", "timeout"}

func (o Outcome) String() string {
	if o >= 0 && int(o) < len(outcomeNames) {
		return outcomeNames[o]
	}
	return fmt.Sprintf("outcome(%d)", int(o))
}

// MarshalText implements encoding.TextMarshaler (used by JSON output).
func (o Outcome) MarshalText() ([]byte, error) { return []byte(o.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (o *Outcome) UnmarshalText(b []byte) error {
	for i, n := range outcomeNames {
		if n == string(b) {
			*o = Outcome(i)
			return nil
		}
	}
	return fmt.Errorf("unknown probe outcome %q", b)
}

// Answered reports whether the network said something about the probe.
func (o Outcome) Answered() bool { return o != Timeout }

// Result describes the answer to one probe.
type Result struct {
	Outcome  Outcome
	TTL      int        // TTL / hop limit the probe was sent with
	Size     int        // IP packet size (headers included)
	MTU      int        // advertised/local MTU for TooBig and LocalTooBig
	From     netip.Addr // sender of the answer, if known
	ICMPType int        // ICMP type of an error, -1 if none
	ICMPCode int        // ICMP code of an error, -1 if none
	RTT      time.Duration
	Detail   string
}

// Flow sends probes on one fixed 5-tuple. It is not safe for concurrent
// use: one probe is in flight at a time, which is what makes answers whose
// ICMP quote is too short to carry the nonce attributable.
type Flow interface {
	// Probe sends one packet of exactly size bytes (IP header included)
	// with the given TTL (0 = the system default) and waits up to timeout.
	// It returns an error only for local failures that say nothing about
	// the path; everything the network did, silence included, is a Result.
	Probe(ctx context.Context, ttl, size int, timeout time.Duration) (Result, error)
	// Label identifies the flow for humans, e.g. "sport 40123".
	Label() string
	// Key is the flow's varying field: source port (UDP) or echo identifier (ICMP).
	Key() int
	Close() error
}

// Network opens flows towards one target.
type Network interface {
	// Open creates flow number i (0-based). Implementations may use i to
	// derive a deterministic source port.
	Open(i int) (Flow, error)
	Target() netip.Addr
	Method() Method
	// MinSize is the smallest valid probe size (headers + matching data).
	MinSize() int
	// DstPort is the UDP destination port (0 for ICMP).
	DstPort() int
}

// Errors returned by networks.
var (
	ErrUnsupported = errors.New("probing is only supported on Linux")
	ErrPermission  = errors.New("permission denied")
)

// Header sizes.
const (
	IPv4Header = 20
	IPv6Header = 40
	L4Header   = 8 // UDP and ICMP echo headers
	// NonceLen bytes of payload identify a probe; they fit in the 8 bytes
	// of payload that RFC 792 minimal ICMP quotes carry after the L4 header.
	NonceLen = 8
	// CompLen is the ICMP checksum compensation word (ICMP method only).
	CompLen = 2
)

// IPHeader returns the IP header size for addr's family.
func IPHeader(addr netip.Addr) int {
	if addr.Unmap().Is4() {
		return IPv4Header
	}
	return IPv6Header
}

// MinSize returns the smallest probe for a family and method.
func MinSize(addr netip.Addr, m Method) int {
	n := IPHeader(addr) + L4Header + NonceLen
	if m == MethodICMP {
		n += CompLen
	}
	return n
}

// Origins of a struct sock_extended_err (linux/errqueue.h).
const (
	OriginNone  = 0
	OriginLocal = 1
	OriginICMP  = 2
	OriginICMP6 = 3
)

// ExtErr is a decoded struct sock_extended_err plus its offender address.
type ExtErr struct {
	Errno    uint32
	Origin   uint8
	Type     uint8
	Code     uint8
	Info     uint32 // MTU for EMSGSIZE errors
	Data     uint32
	Offender netip.Addr
}

const sizeofExtErr = 16

const (
	afInet  = 2
	afInet6 = 10
)

// ParseExtErr decodes the payload of an IP_RECVERR / IPV6_RECVERR control
// message: a struct sock_extended_err in host byte order, followed by the
// offender's sockaddr (SO_EE_OFFENDER).
func ParseExtErr(b []byte) (ExtErr, error) {
	if len(b) < sizeofExtErr {
		return ExtErr{}, fmt.Errorf("short sock_extended_err: %d bytes", len(b))
	}
	ne := binary.NativeEndian
	e := ExtErr{
		Errno:  ne.Uint32(b[0:]),
		Origin: b[4],
		Type:   b[5],
		Code:   b[6],
		Info:   ne.Uint32(b[8:]),
		Data:   ne.Uint32(b[12:]),
	}
	sa := b[sizeofExtErr:]
	if len(sa) >= 2 {
		switch ne.Uint16(sa) {
		case afInet:
			if len(sa) >= 8 {
				e.Offender = netip.AddrFrom4([4]byte(sa[4:8]))
			}
		case afInet6:
			if len(sa) >= 24 {
				e.Offender = netip.AddrFrom16([16]byte(sa[8:24])).Unmap()
			}
		}
	}
	return e, nil
}

const errnoEMSGSIZE = 90

// Classify turns an extended socket error into a probe Result.
func Classify(e ExtErr, target netip.Addr, method Method, ttl, size int) Result {
	r := Result{TTL: ttl, Size: size, From: e.Offender, ICMPType: -1, ICMPCode: -1}
	switch e.Origin {
	case OriginLocal:
		if e.Errno == errnoEMSGSIZE {
			r.Outcome, r.MTU = LocalTooBig, int(e.Info)
			r.Detail = fmt.Sprintf("local stack refused %d bytes (MTU %d)", size, e.Info)
		} else {
			r.Outcome = Unreachable
			r.Detail = fmt.Sprintf("local error (errno %d)", e.Errno)
		}
		return r
	case OriginICMP:
		r.ICMPType, r.ICMPCode = int(e.Type), int(e.Code)
		switch {
		case e.Type == 11 && e.Code == 0:
			r.Outcome, r.Detail = TimeExceeded, "ICMP time exceeded"
		case e.Type == 3 && e.Code == 4:
			r.Outcome, r.MTU = TooBig, int(e.Info)
			r.Detail = fmt.Sprintf("ICMP fragmentation needed, next-hop MTU %d", e.Info)
			if e.Info == 0 {
				r.Detail = "ICMP fragmentation needed without next-hop MTU (pre-RFC 1191 router)"
			}
		case e.Type == 3 && e.Code == 3 && method == MethodUDP && SameAddr(e.Offender, target):
			r.Outcome, r.Detail = Reply, "ICMP port unreachable from target"
		default:
			r.Outcome, r.Detail = Unreachable, ICMP4Name(e.Type, e.Code)
		}
		return r
	case OriginICMP6:
		r.ICMPType, r.ICMPCode = int(e.Type), int(e.Code)
		switch {
		case e.Type == 3 && e.Code == 0:
			r.Outcome, r.Detail = TimeExceeded, "ICMPv6 time exceeded"
		case e.Type == 2:
			r.Outcome, r.MTU = TooBig, int(e.Info)
			r.Detail = fmt.Sprintf("ICMPv6 packet too big, MTU %d", e.Info)
		case e.Type == 1 && e.Code == 4 && method == MethodUDP && SameAddr(e.Offender, target):
			r.Outcome, r.Detail = Reply, "ICMPv6 port unreachable from target"
		default:
			r.Outcome, r.Detail = Unreachable, ICMP6Name(e.Type, e.Code)
		}
		return r
	}
	r.Outcome = Unreachable
	r.Detail = fmt.Sprintf("socket error (errno %d, origin %d)", e.Errno, e.Origin)
	return r
}

// SameAddr compares two addresses, ignoring IPv4-mapped IPv6 forms.
func SameAddr(a, b netip.Addr) bool { return a.IsValid() && a.Unmap() == b.Unmap() }

// ICMP4Name describes an ICMPv4 error.
func ICMP4Name(t, c uint8) string {
	switch t {
	case 3:
		names := map[uint8]string{
			0: "network unreachable", 1: "host unreachable", 2: "protocol unreachable",
			3: "port unreachable", 5: "source route failed", 6: "destination network unknown",
			7: "destination host unknown", 9: "network administratively prohibited",
			10: "host administratively prohibited", 13: "communication administratively prohibited",
		}
		if n, ok := names[c]; ok {
			return "ICMP " + n
		}
		return fmt.Sprintf("ICMP destination unreachable (code %d)", c)
	case 11:
		if c == 1 {
			return "ICMP fragment reassembly time exceeded"
		}
		return "ICMP time exceeded"
	case 12:
		return "ICMP parameter problem"
	}
	return fmt.Sprintf("ICMP type %d code %d", t, c)
}

// ICMP6Name describes an ICMPv6 error.
func ICMP6Name(t, c uint8) string {
	switch t {
	case 1:
		names := map[uint8]string{
			0: "no route to destination", 1: "communication administratively prohibited",
			3: "address unreachable", 4: "port unreachable", 5: "source address failed ingress/egress policy",
			6: "reject route to destination",
		}
		if n, ok := names[c]; ok {
			return "ICMPv6 " + n
		}
		return fmt.Sprintf("ICMPv6 destination unreachable (code %d)", c)
	case 3:
		if c == 1 {
			return "ICMPv6 fragment reassembly time exceeded"
		}
		return "ICMPv6 time exceeded"
	case 4:
		return "ICMPv6 parameter problem"
	}
	return fmt.Sprintf("ICMPv6 type %d code %d", t, c)
}

// Nonce builds the probe identification bytes: 4-byte random key + sequence.
func Nonce(key, seq uint32) [NonceLen]byte {
	var n [NonceLen]byte
	binary.BigEndian.PutUint32(n[0:], key)
	binary.BigEndian.PutUint32(n[4:], seq)
	return n
}

// onesAdd is 16-bit one's complement addition.
func onesAdd(a, b uint16) uint16 {
	s := uint32(a) + uint32(b)
	return uint16(s&0xffff + s>>16)
}

// onesSum is the one's complement sum of b as big-endian 16-bit words.
func onesSum(b []byte) uint16 {
	var s uint16
	for i := 0; i+1 < len(b); i += 2 {
		s = onesAdd(s, binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s = onesAdd(s, uint16(b[len(b)-1])<<8)
	}
	return s
}

// EchoRequest builds an ICMP (or ICMPv6) echo request of icmpLen bytes
// (ICMP header included) whose checksum does not depend on seq, nonce or
// the length: the compensation word at offset 8 cancels the one's
// complement sum of everything that varies between the probes of a flow
// (sequence number, nonce, filler and, for ICMPv6, the pseudo-header
// length). The kernel fills in the identifier and the checksum; both are
// then constant for the flow, so balancers hashing on the first bytes of
// the ICMP header keep the flow on one path (Paris traceroute).
//
// Layout: type, code, checksum(2), id(2), seq(2), comp(2), nonce(8), filler.
func EchoRequest(v6 bool, icmpLen int, seq uint16, nonce [NonceLen]byte) []byte {
	b := make([]byte, icmpLen)
	b[0] = 8
	if v6 {
		b[0] = 128
	}
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[L4Header+CompLen:], nonce[:])
	for i := L4Header + CompLen + NonceLen; i < len(b); i++ {
		b[i] = byte(i) // non-zero filler defeats link-layer compression
	}
	// Sum of the varying words (checksum, id and comp are zero here; the
	// type/code word is constant and excluded).
	s := onesSum(b[4:])
	if v6 {
		s = onesAdd(s, uint16(icmpLen>>16))
		s = onesAdd(s, uint16(icmpLen))
	}
	binary.BigEndian.PutUint16(b[L4Header:], ^s)
	return b
}

// EchoVarSum returns the one's complement sum of the words EchoRequest
// keeps constant (everything after the checksum, plus the ICMPv6 length);
// it is 0xffff for every packet EchoRequest builds. Exposed for tests.
func EchoVarSum(b []byte, v6 bool) uint16 {
	s := onesSum(b[4:])
	if v6 {
		s = onesAdd(s, uint16(len(b)>>16))
		s = onesAdd(s, uint16(len(b)))
	}
	return s
}

// QuoteMatches checks the (possibly truncated) quote of the offending
// datagram's transport payload returned with an error-queue message.
func QuoteMatches(m Method, data []byte, seq uint16, nonce [NonceLen]byte) bool {
	if m == MethodUDP {
		k := min(len(data), NonceLen)
		return string(data[:k]) == string(nonce[:k])
	}
	if len(data) >= L4Header && binary.BigEndian.Uint16(data[6:]) != seq {
		return false
	}
	off := L4Header + CompLen
	if len(data) > off {
		k := min(len(data)-off, NonceLen)
		return string(data[off:off+k]) == string(nonce[:k])
	}
	return true
}

// Route describes the local side of the path to a target.
type Route struct {
	Local     netip.Addr `json:"local_address"`
	Interface string     `json:"interface,omitempty"`
	IfMTU     int        `json:"interface_mtu,omitempty"`
	RouteMTU  int        `json:"route_mtu,omitempty"`
}
