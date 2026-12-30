package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/dns-cutover-check/internal/dnswire"
)

// DefaultMaxAXFRRecords bounds the size of a zone transfer.
const DefaultMaxAXFRRecords = 5_000_000

// AXFR performs a full zone transfer (RFC 5936) over TCP and returns every
// record of the zone, the opening SOA first and without the closing SOA.
// ctx bounds the whole transfer; Timeout bounds each read.
func (n *Net) AXFR(ctx context.Context, server netip.AddrPort, zone string, maxRecords int) ([]dnswire.RR, error) {
	if maxRecords <= 0 {
		maxRecords = DefaultMaxAXFRRecords
	}
	zone = dnswire.CanonicalName(zone)
	q := &dnswire.Msg{Header: dnswire.Header{ID: RandomID()},
		Question: []dnswire.Question{{Name: zone, Type: dnswire.TypeAXFR, Class: dnswire.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	conn, err := n.dialer().DialContext(ctx, "tcp", server.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
	if _, err := conn.Write(append(frame, wire...)); err != nil {
		return nil, err
	}
	var out []dnswire.RR
	soaSeen := 0
	for msgs := 0; ; msgs++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(n.timeout()))
		var lb [2]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			if errors.Is(err, io.EOF) && msgs > 0 {
				return nil, errors.New("AXFR: connection closed before the closing SOA")
			}
			return nil, err
		}
		buf := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return nil, err
		}
		resp, err := dnswire.Unpack(buf)
		if err != nil {
			return nil, fmt.Errorf("AXFR: %w", err)
		}
		if !resp.Response || resp.ID != q.ID {
			return nil, ErrMismatch
		}
		if resp.Rcode != dnswire.RcodeSuccess {
			return nil, fmt.Errorf("AXFR refused by %s: %s", server, dnswire.RcodeString(resp.Rcode))
		}
		for _, rr := range resp.Answer {
			if rr.Type == dnswire.TypeSOA && dnswire.EqualNames(rr.Name, zone) {
				soaSeen++
				if soaSeen == 2 {
					return out, nil
				}
			} else if soaSeen == 0 {
				return nil, errors.New("AXFR: first record is not the zone SOA")
			}
			if len(out) >= maxRecords {
				return nil, fmt.Errorf("AXFR: more than %d records", maxRecords)
			}
			out = append(out, rr)
		}
		if len(resp.Answer) == 0 {
			return nil, errors.New("AXFR: empty response (transfer not allowed?)")
		}
	}
}
