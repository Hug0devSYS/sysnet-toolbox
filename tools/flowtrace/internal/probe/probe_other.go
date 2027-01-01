//go:build !linux

package probe

import "net/netip"

// New is only implemented on Linux (IP_RECVERR error queues).
func New(target netip.Addr, method Method, port, sportBase int) (Network, error) {
	return nil, ErrUnsupported
}

// LookupRoute is only implemented on Linux.
func LookupRoute(target netip.Addr) (Route, error) { return Route{}, ErrUnsupported }
