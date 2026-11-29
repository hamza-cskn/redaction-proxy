// Package sinkhole is the agent container's DNS server (design §3.1, §3.4).
// Every A query is answered with a synthetic address from 198.18.0.0/16
// (D-61; the other half of the range is for the stand-ins of addresses); AAAA queries get an empty answer (D-74). No query is ever
// forwarded, so DNS can't carry data out of the sandbox. The gateway maps a
// connection to a synthetic address back to the name the agent asked for,
// checks the allowlist and resolves the real address itself.
package sinkhole

import (
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/fnv"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"redactproxy/internal/alarm"
	"redactproxy/internal/dns"
	"redactproxy/internal/marker"
)

// Target is what a synthetic address stands for.
type Target struct {
	Name   string // the name the agent resolved: lowercase, no trailing dot
	Marker bool   // Name is an ip or hostname marker (§3.4)
}

// Config configures a sinkhole.
type Config struct {
	Pool netip.Prefix // synthetic addresses; default 198.18.0.0/16 (D-61)
	TTL  uint32       // seconds; default 1, so stale answers expire fast
	// MarkerKnown reports whether a marker may be resolved: registered in
	// the store, within this container's scope (§4.1). Only ip and hostname
	// markers are ever passed in.
	MarkerKnown func(marker.Match) bool
	// Find finds the markers in a name; default marker.FindAll. One that
	// finds stand-ins too makes a host name's stand-in resolve as its marker.
	Find func(string) []marker.Match
	Log  *slog.Logger
	// Known, if set, finds a dictionary value in a queried name; such a
	// query is answered as nonexistent and Alarm raised.
	Known func(name string) (id, typ string, ok bool)
	Alarm func(alarm.Event)
}

// Server answers DNS queries. It is safe for concurrent use.
type Server struct {
	cfg   Config
	mu    sync.Mutex
	size  uint64
	base  netip.Addr
	slots map[uint64]*list.Element // pool index → entry
	names map[string]*list.Element
	lru   *list.List // front = most recently used
}

type entry struct {
	slot   uint64
	target Target
}

var defaultPool = netip.MustParsePrefix("198.18.0.0/16")

// New returns a sinkhole.
func New(cfg Config) *Server {
	if !cfg.Pool.IsValid() {
		cfg.Pool = defaultPool
	}
	if cfg.TTL == 0 {
		cfg.TTL = 1
	}
	if cfg.MarkerKnown == nil {
		cfg.MarkerKnown = func(marker.Match) bool { return false }
	}
	if cfg.Find == nil {
		cfg.Find = marker.FindAll
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Server{
		cfg:   cfg,
		size:  1 << (32 - cfg.Pool.Masked().Bits()),
		base:  cfg.Pool.Masked().Addr(),
		slots: map[uint64]*list.Element{},
		names: map[string]*list.Element{},
		lru:   list.New(),
	}
}

// Lookup returns the target of a synthetic address and counts as a use, so
// the mapping of an address in use is the last to be reused.
func (s *Server) Lookup(a netip.Addr) (Target, bool) {
	if !s.cfg.Pool.Contains(a) {
		return Target{}, false
	}
	off := binary.BigEndian.Uint32(a.AsSlice()) - binary.BigEndian.Uint32(s.base.AsSlice())
	s.mu.Lock()
	defer s.mu.Unlock()
	el, ok := s.slots[uint64(off)]
	if !ok {
		return Target{}, false
	}
	s.lru.MoveToFront(el)
	return el.Value.(*entry).target, true
}

// address returns the synthetic address for t, assigning one if needed.
// The first choice is a hash of the name, so a name keeps its address
// across restarts unless it collided; when the pool is full, the least
// recently used mapping is reused.
func (s *Server) address(t Target) netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if el, ok := s.names[t.Name]; ok {
		s.lru.MoveToFront(el)
		return s.addrOf(el.Value.(*entry).slot)
	}
	if uint64(s.lru.Len()) >= s.size {
		old := s.lru.Back()
		e := old.Value.(*entry)
		s.lru.Remove(old)
		delete(s.slots, e.slot)
		delete(s.names, e.target.Name)
	}
	h := fnv.New64a()
	h.Write([]byte(t.Name))
	slot := h.Sum64() % s.size
	for {
		if _, taken := s.slots[slot]; !taken {
			break
		}
		slot = (slot + 1) % s.size
	}
	el := s.lru.PushFront(&entry{slot: slot, target: t})
	s.slots[slot] = el
	s.names[t.Name] = el
	return s.addrOf(slot)
}

func (s *Server) addrOf(slot uint64) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(s.base.AsSlice())+uint32(slot))
	return netip.AddrFrom4(b)
}

// Answer returns the response to a query packet, or nil when the packet
// doesn't deserve one.
func (s *Server) Answer(pkt []byte) []byte {
	q, err := dns.ParseQuery(pkt)
	if err != nil {
		var fe *dns.FormatError
		if errors.As(err, &fe) {
			return dns.ErrorResponse(fe.ID, dns.RcodeFormatError)
		}
		return nil
	}
	rcode, addrs := s.resolve(q)
	// The name may carry data (DNS exfiltration): only a hash is logged (N2).
	sum := sha256.Sum256([]byte(q.Question.Name))
	s.cfg.Log.Debug("dns query", "name_sha256", hex.EncodeToString(sum[:6]), "type", q.Question.Type, "rcode", rcode)
	return dns.Response(q, rcode, addrs, s.cfg.TTL)
}

func (s *Server) resolve(q dns.Query) (int, []netip.Addr) {
	switch {
	case q.Opcode != 0:
		return dns.RcodeNotImp, nil
	case q.Question.Class != dns.ClassIN:
		return dns.RcodeRefused, nil
	}
	t := Target{Name: q.Question.Name}
	if s.cfg.Known != nil {
		if id, typ, ok := s.cfg.Known(t.Name); ok {
			// A name the dictionary knows, in clear: the sandbox can't have
			// it but by a leak or a guess (brief §4.3).
			s.cfg.Alarm(alarm.Event{Face: "dns", Kind: "a DNS query for a name the dictionary knows, in clear", MarkerID: id, Type: typ,
				Detail: "answered as nonexistent"})
			return dns.RcodeNameError, nil
		}
	}
	if ms := s.cfg.Find(t.Name); len(ms) == 1 && ms[0].Start == 0 && ms[0].End == len(t.Name) {
		// A marker name, or a stand-in, resolves only if it is a registered
		// ip or hostname marker in scope.
		m := ms[0]
		if (m.Type != marker.IP && m.Type != marker.Hostname) || !s.cfg.MarkerKnown(m) {
			return dns.RcodeNameError, nil
		}
		t.Marker = true
	}
	switch q.Question.Type {
	case dns.TypeA, dns.TypeANY:
		return dns.RcodeSuccess, []netip.Addr{s.address(t)}
	}
	return dns.RcodeSuccess, nil // AAAA and every other type: no data (D-74)
}

// ServeUDP answers queries on pc until it is closed.
func (s *Server) ServeUDP(pc net.PacketConn) error {
	buf := make([]byte, 4096)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if resp := s.Answer(buf[:n]); resp != nil {
			pc.WriteTo(resp, from)
		}
	}
}

// ServeTCP answers length-prefixed queries on connections from l until it
// is closed.
func (s *Server) ServeTCP(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.serveConn(c)
	}
}

const tcpIdle = 10 * time.Second

func (s *Server) serveConn(c net.Conn) {
	defer c.Close()
	var lenBuf [2]byte
	for {
		c.SetDeadline(time.Now().Add(tcpIdle))
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint16(lenBuf[:])
		if n > 4096 {
			return
		}
		pkt := make([]byte, n)
		if _, err := io.ReadFull(c, pkt); err != nil {
			return
		}
		resp := s.Answer(pkt)
		if resp == nil {
			return
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...)); err != nil {
			return
		}
	}
}
