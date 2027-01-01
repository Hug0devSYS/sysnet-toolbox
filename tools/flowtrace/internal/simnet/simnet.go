// Package simnet simulates a routed network with per-flow and per-packet
// load balancing for tests: routers with several equal-cost next hops,
// link MTUs with or without ICMP signalling, dead members, silent or
// rate-limited routers, filtering routers and routing loops. It implements
// probe.Network; probes return immediately (no real waiting).
package simnet

import (
	"context"
	"fmt"
	"hash/fnv"
	"net/netip"
	"sync"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/flowtrace/internal/probe"
)

// Node is a router (or the target when its address is the target's).
type Node struct {
	Addr netip.Addr
	Next []*Link // equal-cost next hops; hashed per flow unless PerPacket
	// PerPacket: round-robin over Next for every packet.
	PerPacket bool
	// Silent: never sends ICMP time exceeded.
	Silent bool
	// Reject: answers every probe it would forward with this ICMP
	// unreachable code (e.g. 13, communication administratively prohibited);
	// like a real forwarding filter, TTL expiry is handled first.
	Reject int
	// Rate limit of the ICMP errors this node sends: Burst tokens, one more
	// per Refill of virtual time (0 = unlimited). Typical Linux: 6 and 1s.
	Burst  int
	Refill time.Duration
	// Salt changes this node's hash so that two nodes do not make
	// correlated choices.
	Salt string

	rr     int
	tokens float64
	last   time.Duration
	init   bool
}

// Link leads to the next node.
type Link struct {
	To  *Node
	MTU int // 0 = 1500
	// SendPTB: the node before the link answers oversized packets with
	// ICMP fragmentation needed / packet too big; otherwise they vanish.
	SendPTB bool
	// Dead: the link drops every packet (dead ECMP member).
	Dead bool
}

// Net is a simulated network seen from one source host.
type Net struct {
	Dst      netip.Addr
	Meth     probe.Method
	Port     int
	LocalMTU int     // 0 = 1500
	First    []*Link // the source's own (possibly ECMP) routes
	// TargetSilent: the target never answers.
	TargetSilent bool
	// HopDelay is the simulated one-way delay per hop (0 = 1ms).
	HopDelay time.Duration
	// Timeout is the virtual time a lost probe costs (0 = 1s).
	Timeout time.Duration
	// KeyBase is the first flow key (0 = 40000).
	KeyBase int

	mu     sync.Mutex
	clock  time.Duration
	Probes int
	rr     int
}

// Target implements probe.Network.
func (n *Net) Target() netip.Addr { return n.Dst }

// Method implements probe.Network.
func (n *Net) Method() probe.Method {
	if n.Meth == "" {
		return probe.MethodUDP
	}
	return n.Meth
}

// MinSize implements probe.Network.
func (n *Net) MinSize() int { return probe.MinSize(n.Dst, n.Method()) }

// DstPort implements probe.Network.
func (n *Net) DstPort() int {
	if n.Method() == probe.MethodICMP {
		return 0
	}
	if n.Port == 0 {
		return 33434
	}
	return n.Port
}

// Open implements probe.Network.
func (n *Net) Open(i int) (probe.Flow, error) {
	base := n.KeyBase
	if base == 0 {
		base = 40000
	}
	return &flow{net: n, key: base + i}, nil
}

type flow struct {
	net *Net
	key int
}

func (f *flow) Key() int { return f.key }
func (f *flow) Label() string {
	if f.net.Method() == probe.MethodICMP {
		return fmt.Sprintf("icmp id %d", f.key)
	}
	return fmt.Sprintf("sport %d", f.key)
}
func (f *flow) Close() error { return nil }

func (n *Net) choose(from *Node, links []*Link, key int) *Link {
	if len(links) == 1 {
		return links[0]
	}
	if from == nil {
		h := fnv.New32a()
		fmt.Fprintf(h, "src|%d", key)
		return links[int(h.Sum32()%uint32(len(links)))]
	}
	if from.PerPacket {
		from.rr++
		return links[from.rr%len(links)]
	}
	h := fnv.New32a()
	fmt.Fprintf(h, "%s|%s|%d", from.Addr, from.Salt, key)
	return links[int(h.Sum32()%uint32(len(links)))]
}

func (n *Net) allow(node *Node) bool {
	if node.Burst <= 0 {
		return true
	}
	if !node.init {
		node.tokens, node.last, node.init = float64(node.Burst), n.clock, true
	}
	if node.Refill > 0 {
		node.tokens += float64(n.clock-node.last) / float64(node.Refill)
		if node.tokens > float64(node.Burst) {
			node.tokens = float64(node.Burst)
		}
	}
	node.last = n.clock
	if node.tokens >= 1 {
		node.tokens--
		return true
	}
	return false
}

// Probe implements probe.Flow.
func (f *flow) Probe(ctx context.Context, ttl, size int, timeout time.Duration) (probe.Result, error) {
	if err := ctx.Err(); err != nil {
		return probe.Result{}, err
	}
	n := f.net
	n.mu.Lock()
	defer n.mu.Unlock()
	n.Probes++
	if ttl == 0 {
		ttl = 64
	}
	delay := n.HopDelay
	if delay == 0 {
		delay = time.Millisecond
	}
	lost := n.Timeout
	if lost == 0 {
		lost = time.Second
	}
	r := probe.Result{TTL: ttl, Size: size, ICMPType: -1, ICMPCode: -1}
	timeoutRes := func() (probe.Result, error) {
		n.clock += lost
		r.Outcome, r.RTT, r.Detail = probe.Timeout, timeout, "no answer"
		return r, nil
	}
	answer := func(hops int, o probe.Outcome, from netip.Addr, detail string) (probe.Result, error) {
		rtt := time.Duration(2*hops) * delay
		n.clock += rtt
		r.Outcome, r.From, r.RTT, r.Detail = o, from, rtt, detail
		return r, nil
	}
	v6 := n.Dst.Is6()
	links := n.First
	var node *Node
	for hop := 1; ; hop++ {
		if len(links) == 0 {
			return answer(hop, probe.Unreachable, node.Addr, "ICMP network unreachable")
		}
		l := n.choose(node, links, f.key)
		mtu := l.MTU
		if mtu == 0 {
			mtu = 1500
		}
		if node == nil && n.LocalMTU > 0 && size > n.LocalMTU {
			r.Outcome, r.MTU, r.Detail = probe.LocalTooBig, n.LocalMTU, "local MTU"
			return r, nil
		}
		if size > mtu {
			if node == nil {
				r.Outcome, r.MTU, r.Detail = probe.LocalTooBig, mtu, "local MTU"
				return r, nil
			}
			if l.SendPTB && n.allow(node) {
				res, _ := answer(hop-1, probe.TooBig, node.Addr, "fragmentation needed")
				res.MTU = mtu
				if v6 {
					res.ICMPType, res.ICMPCode = 2, 0
				} else {
					res.ICMPType, res.ICMPCode = 3, 4
				}
				return res, nil
			}
			return timeoutRes()
		}
		if l.Dead {
			return timeoutRes()
		}
		node = l.To
		if node.Addr == n.Dst {
			if n.TargetSilent {
				return timeoutRes()
			}
			if n.Method() == probe.MethodUDP && !n.allow(node) {
				return timeoutRes() // port unreachable is rate limited too
			}
			return answer(hop, probe.Reply, node.Addr, "reply from target")
		}
		if hop == ttl {
			if node.Silent || !n.allow(node) {
				return timeoutRes()
			}
			return answer(hop, probe.TimeExceeded, node.Addr, "time exceeded")
		}
		if node.Reject > 0 {
			if !n.allow(node) {
				return timeoutRes()
			}
			res, _ := answer(hop, probe.Unreachable, node.Addr, probe.ICMP4Name(3, uint8(node.Reject)))
			res.ICMPType, res.ICMPCode = 3, node.Reject
			return res, nil
		}
		links = node.Next
	}
}

// Chain links nodes one after another with default links and returns the
// first link.
func Chain(nodes ...*Node) *Link {
	for i := 0; i+1 < len(nodes); i++ {
		nodes[i].Next = []*Link{{To: nodes[i+1]}}
	}
	return &Link{To: nodes[0]}
}

// A parses an address (panics on error; tests only).
func A(s string) netip.Addr { return netip.MustParseAddr(s) }
