//go:build linux

package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"
)

// Linux socket option values (identical on every architecture).
const (
	solIP             = 0
	solIPv6           = 41
	ipTTL             = 2
	ipMTUDiscover     = 10
	ipRecvErr         = 11
	ipMTU             = 14
	ipPMTUDiscProbe   = 3
	ipv6UnicastHops   = 16
	ipv6MTUDiscover   = 23
	ipv6MTU           = 24
	ipv6RecvErr       = 25
	ipv6PMTUDiscProbe = 3
	ipv6DontFrag      = 62
	protoICMP         = 1
	protoICMPv6       = 58
)

type linuxNet struct {
	target    netip.Addr
	method    Method
	port      int
	sportBase int
	v6        bool
}

// New returns a Linux network towards target. port is the UDP destination
// port (ignored for ICMP). sportBase, when non-zero, pins flow i to source
// port (UDP) or echo identifier (ICMP) sportBase+i so a run can be
// reproduced; otherwise the kernel picks distinct ephemeral values.
// For MethodICMP it checks that unprivileged ping sockets are allowed and
// returns an error wrapping ErrPermission otherwise.
func New(target netip.Addr, method Method, port, sportBase int) (Network, error) {
	if !target.IsValid() {
		return nil, errors.New("invalid target address")
	}
	if method != MethodICMP && method != MethodUDP {
		return nil, fmt.Errorf("unknown method %q", method)
	}
	if method == MethodUDP && (port < 1 || port > 65535) {
		return nil, fmt.Errorf("invalid UDP port %d", port)
	}
	if sportBase < 0 || sportBase > 65535 {
		return nil, fmt.Errorf("invalid source port base %d", sportBase)
	}
	target = target.Unmap()
	n := &linuxNet{target: target, method: method, port: port, sportBase: sportBase, v6: target.Is6()}
	if method == MethodICMP {
		n.port = 0
	}
	fd, err := n.socket()
	if err != nil {
		return nil, err
	}
	syscall.Close(fd)
	return n, nil
}

func (n *linuxNet) Target() netip.Addr { return n.target }
func (n *linuxNet) Method() Method     { return n.method }
func (n *linuxNet) MinSize() int       { return MinSize(n.target, n.method) }
func (n *linuxNet) DstPort() int       { return n.port }

func (n *linuxNet) socket() (int, error) {
	fam, proto := syscall.AF_INET, 0
	if n.v6 {
		fam = syscall.AF_INET6
	}
	if n.method == MethodICMP {
		proto = protoICMP
		if n.v6 {
			proto = protoICMPv6
		}
	}
	fd, err := syscall.Socket(fam, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, proto)
	if err != nil {
		if n.method == MethodICMP && (errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)) {
			return -1, fmt.Errorf("%w: unprivileged ICMP sockets are disabled (sysctl net.ipv4.ping_group_range); use --method udp", ErrPermission)
		}
		return -1, fmt.Errorf("socket: %w", err)
	}
	opts := [][3]int{{solIP, ipMTUDiscover, ipPMTUDiscProbe}, {solIP, ipRecvErr, 1}}
	if n.v6 {
		opts = [][3]int{{solIPv6, ipv6MTUDiscover, ipv6PMTUDiscProbe}, {solIPv6, ipv6RecvErr, 1}, {solIPv6, ipv6DontFrag, 1}}
	}
	for _, o := range opts {
		if err := syscall.SetsockoptInt(fd, o[0], o[1], o[2]); err != nil {
			syscall.Close(fd)
			return -1, fmt.Errorf("setsockopt(%d, %d): %w", o[0], o[1], err)
		}
	}
	return fd, nil
}

func (n *linuxNet) sockaddr(addr netip.Addr, port int) (syscall.Sockaddr, error) {
	if !n.v6 {
		return &syscall.SockaddrInet4{Port: port, Addr: addr.As4()}, nil
	}
	sa := &syscall.SockaddrInet6{Port: port, Addr: addr.As16()}
	if z := addr.Zone(); z != "" {
		ifi, err := net.InterfaceByName(z)
		if err != nil {
			return nil, fmt.Errorf("zone %q: %w", z, err)
		}
		sa.ZoneId = uint32(ifi.Index)
	}
	return sa, nil
}

// Open creates flow i: one socket, bound and connected for the whole run.
func (n *linuxNet) Open(i int) (Flow, error) {
	fd, err := n.socket()
	if err != nil {
		return nil, err
	}
	if n.sportBase > 0 {
		p := n.sportBase + i
		if p > 65535 {
			syscall.Close(fd)
			return nil, fmt.Errorf("source port %d out of range (lower --sport-base or --flows)", p)
		}
		any := netip.IPv4Unspecified()
		if n.v6 {
			any = netip.IPv6Unspecified()
		}
		sa, _ := n.sockaddr(any, p)
		if err := syscall.Bind(fd, sa); err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("bind source port %d: %w", p, err)
		}
	}
	sa, err := n.sockaddr(n.target, n.port)
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if err := syscall.Connect(fd, sa); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("connect to %s: %w", n.target, err)
	}
	key := 0
	if ls, err := syscall.Getsockname(fd); err == nil {
		switch a := ls.(type) {
		case *syscall.SockaddrInet4:
			key = a.Port
		case *syscall.SockaddrInet6:
			key = a.Port
		}
	}
	f := os.NewFile(uintptr(fd), "flow")
	conn, err := net.FilePacketConn(f)
	f.Close()
	if err != nil {
		return nil, fmt.Errorf("wrapping socket: %w", err)
	}
	rc, err := conn.(syscall.Conn).SyscallConn()
	if err != nil {
		conn.Close()
		return nil, err
	}
	var kb [4]byte
	if _, err := rand.Read(kb[:]); err != nil {
		conn.Close()
		return nil, err
	}
	return &linuxFlow{net: n, conn: conn, rc: rc, key: key, nonceKey: binary.BigEndian.Uint32(kb[:])}, nil
}

type linuxFlow struct {
	net      *linuxNet
	conn     net.PacketConn
	rc       syscall.RawConn
	key      int
	nonceKey uint32
	seq      uint32
}

func (f *linuxFlow) Key() int { return f.key }

func (f *linuxFlow) Label() string {
	if f.net.method == MethodICMP {
		return fmt.Sprintf("icmp id %d", f.key)
	}
	return fmt.Sprintf("sport %d", f.key)
}

func (f *linuxFlow) Close() error { return f.conn.Close() }

func (f *linuxFlow) setTTL(ttl int) error {
	v := ttl
	if v == 0 {
		v = -1 // system default
	}
	level, opt := solIP, ipTTL
	if f.net.v6 {
		level, opt = solIPv6, ipv6UnicastHops
	}
	var serr error
	if err := f.rc.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), level, opt, v) }); err != nil {
		return err
	}
	return serr
}

// drain discards answers to earlier probes (late or duplicated ICMP) so
// that an answer whose quote is too short to be matched can only belong
// to the probe in flight.
func (f *linuxFlow) drain() {
	buf := make([]byte, 2048)
	oob := make([]byte, 512)
	_ = f.rc.Read(func(fd uintptr) bool {
		for i := 0; i < 256; i++ {
			if _, _, _, _, err := syscall.Recvmsg(int(fd), buf, oob, syscall.MSG_ERRQUEUE); err != nil {
				break
			}
		}
		for i := 0; i < 256; i++ {
			_, _, err := syscall.Recvfrom(int(fd), buf, 0)
			if errors.Is(err, syscall.EAGAIN) {
				break
			}
		}
		return true
	})
}

// Probe sends one probe with the given TTL and waits for its answer.
func (f *linuxFlow) Probe(ctx context.Context, ttl, size int, timeout time.Duration) (Result, error) {
	n := f.net
	if size < n.MinSize() || size > 65535 {
		return Result{}, fmt.Errorf("probe size %d out of range [%d, 65535]", size, n.MinSize())
	}
	if ttl < 0 || ttl > 255 {
		return Result{}, fmt.Errorf("TTL %d out of range [1, 255]", ttl)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if err := f.setTTL(ttl); err != nil {
		return Result{}, fmt.Errorf("setting TTL %d: %w", ttl, err)
	}
	f.drain()

	f.seq++
	seq := f.seq
	nonce := Nonce(f.nonceKey, seq)
	pkt := f.packet(size, uint16(seq), nonce)
	base := Result{TTL: ttl, Size: size, ICMPType: -1, ICMPCode: -1}

	start := time.Now()
	var werr error
	if err := f.rc.Write(func(fd uintptr) bool {
		_, werr = syscall.Write(int(fd), pkt)
		return !errors.Is(werr, syscall.EAGAIN)
	}); err != nil {
		return Result{}, err
	}
	if werr != nil {
		if errors.Is(werr, syscall.EMSGSIZE) {
			mtu := 0
			_ = f.rc.Control(func(fd uintptr) { mtu = getMTU(int(fd), n.v6) })
			r := base
			r.Outcome, r.MTU = LocalTooBig, mtu
			r.Detail = fmt.Sprintf("local stack refused %d bytes (route/interface MTU %d)", size, mtu)
			return r, nil
		}
		if r, ok := localSendError(werr, base); ok {
			return r, nil
		}
		return Result{}, fmt.Errorf("send: %w", werr)
	}

	deadline := start.Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = f.conn.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = f.conn.SetReadDeadline(time.Now()) })
	defer stop()

	var (
		res  Result
		done bool
		rerr error
		buf  = make([]byte, 65536)
		oob  = make([]byte, 512)
	)
	err := f.rc.Read(func(fd uintptr) bool {
		for {
			m, oobn, _, _, err := syscall.Recvmsg(int(fd), buf, oob, syscall.MSG_ERRQUEUE)
			if err == nil {
				if r, ok := f.fromErrQueue(buf[:m], oob[:oobn], ttl, size, uint16(seq), nonce); ok {
					res, done = r, true
					return true
				}
				continue
			}
			if !errors.Is(err, syscall.EAGAIN) {
				rerr = fmt.Errorf("recvmsg(MSG_ERRQUEUE): %w", err)
				return true
			}
			m, _, err = syscall.Recvfrom(int(fd), buf, 0)
			switch {
			case err == nil:
				if f.isReply(buf[:m], uint16(seq), nonce) {
					r := base
					r.Outcome, r.From, r.Detail = Reply, n.target, "echo reply"
					if n.method == MethodUDP {
						r.Detail = "UDP answer from target"
					}
					res, done = r, true
					return true
				}
				continue
			case errors.Is(err, syscall.EAGAIN):
				return false
			default:
				// A pending socket error (ECONNREFUSED, EHOSTUNREACH...)
				// that is also queued on the error queue: read it there.
				continue
			}
		}
	})
	rtt := time.Since(start)
	switch {
	case done:
		res.RTT = rtt
		return res, nil
	case rerr != nil:
		return Result{}, rerr
	case err != nil && ctx.Err() != nil:
		return Result{}, ctx.Err()
	case err != nil && !errors.Is(err, os.ErrDeadlineExceeded):
		return Result{}, err
	}
	r := base
	r.Outcome, r.RTT, r.Detail = Timeout, rtt, "no answer"
	return r, nil
}

// packet builds the transport payload handed to the kernel.
func (f *linuxFlow) packet(size int, seq uint16, nonce [NonceLen]byte) []byte {
	l4 := size - IPHeader(f.net.target)
	if f.net.method == MethodICMP {
		return EchoRequest(f.net.v6, l4, seq, nonce)
	}
	b := make([]byte, l4-L4Header)
	copy(b, nonce[:])
	for i := NonceLen; i < len(b); i++ {
		b[i] = byte(i)
	}
	return b
}

func (f *linuxFlow) isReply(b []byte, seq uint16, nonce [NonceLen]byte) bool {
	if f.net.method == MethodUDP {
		return true // any datagram from the connected peer proves delivery
	}
	want := byte(0)
	if f.net.v6 {
		want = 129
	}
	off := L4Header + CompLen
	return len(b) >= off+NonceLen && b[0] == want &&
		binary.BigEndian.Uint16(b[6:]) == seq && [NonceLen]byte(b[off:off+NonceLen]) == nonce
}

func (f *linuxFlow) fromErrQueue(data, oob []byte, ttl, size int, seq uint16, nonce [NonceLen]byte) (Result, bool) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return Result{}, false
	}
	for _, m := range msgs {
		if !(m.Header.Level == solIP && m.Header.Type == ipRecvErr) &&
			!(m.Header.Level == solIPv6 && m.Header.Type == ipv6RecvErr) {
			continue
		}
		e, err := ParseExtErr(m.Data)
		if err != nil {
			continue
		}
		if !QuoteMatches(f.net.method, data, seq, nonce) {
			return Result{}, false
		}
		return Classify(e, f.net.target, f.net.method, ttl, size), true
	}
	return Result{}, false
}

func localSendError(err error, r Result) (Result, bool) {
	r.Outcome = Unreachable
	switch {
	case errors.Is(err, syscall.ENETUNREACH):
		r.Detail = "no route to target (local)"
	case errors.Is(err, syscall.EHOSTUNREACH):
		r.Detail = "host unreachable (local neighbour resolution failed)"
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		r.Detail = "blocked by the local firewall (output chain)"
	case errors.Is(err, syscall.ECONNREFUSED):
		r.Outcome, r.Detail = Reply, "port unreachable from target"
	default:
		return Result{}, false
	}
	return r, true
}

func getMTU(fd int, v6 bool) int {
	level, opt := solIP, ipMTU
	if v6 {
		level, opt = solIPv6, ipv6MTU
	}
	v, err := syscall.GetsockoptInt(fd, level, opt)
	if err != nil {
		return 0
	}
	return v
}

// LookupRoute asks the kernel which local address and interface it would
// use to reach target, and the MTU of that route. No packet is sent.
func LookupRoute(target netip.Addr) (Route, error) {
	target = target.Unmap()
	n := &linuxNet{target: target, method: MethodUDP, v6: target.Is6()}
	fd, err := n.socket()
	if err != nil {
		return Route{}, err
	}
	defer syscall.Close(fd)
	sa, err := n.sockaddr(target, 9)
	if err != nil {
		return Route{}, err
	}
	if err := syscall.Connect(fd, sa); err != nil {
		return Route{}, fmt.Errorf("no route to %s: %w", target, err)
	}
	var r Route
	r.RouteMTU = getMTU(fd, n.v6)
	ls, err := syscall.Getsockname(fd)
	if err != nil {
		return r, err
	}
	switch a := ls.(type) {
	case *syscall.SockaddrInet4:
		r.Local = netip.AddrFrom4(a.Addr)
	case *syscall.SockaddrInet6:
		r.Local = netip.AddrFrom16(a.Addr)
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return r, nil
	}
	for _, ifi := range ifs {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Unmap() == r.Local {
					r.Interface, r.IfMTU = ifi.Name, ifi.MTU
					return r, nil
				}
			}
		}
	}
	return r, nil
}
