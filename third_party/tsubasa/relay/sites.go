// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/link"
)

// Under a look a flow begins by asking for a site by its name, for anyone on the way to read.
// There are networks that do, and that behind a name they do not let through drop whatever the
// client sends to that address and port, for minutes; what the server sends still arrives
// (gfw.report/publications/usenixsecurity25/en).
//
// So the client has several names, and a server ports to spare (crypto.CapElsewhere). Every flow
// is the trial of its name: where nothing sent behind a hello arrives, the server is asked at
// another port, and at the old one too, each in the name of another site (dialServer). If the one
// answers and the other does not, and the hello was answered before, the name is not asked for again
// for a day (answerSilence).

// siteNames is what a client asks for that was given no name. Each serves HTTP/3, answers as the
// look's server does, takes a request behind the hello of one who comes again, and opened from
// where names are read (2026-12). All are served by one company, whose machines stand in the networks
// of a thousand others and whose datagrams grow as the look's server's do (link.GrowsFrom).
var siteNames = []string{
	"www.balenciaga.com", "www.beneteau.com", "www.bottegaveneta.com", "www.choicehotels.com",
	"www.concur.com", "www.dell.com", "www.etam.com", "www.frenchbee.com",
	"www.fullertonhotels.com", "www.hansgrohe.com", "www.hitachi-hightech.com", "www.intervalworld.com",
	"www.keurigdrpepper.com", "www.lacoste.com", "www.loewe.com", "www.maersk.com",
	"www.maxongroup.com", "www.moet.com", "www.parkhotelgroup.com", "www.repsol.com",
	"www.scalemates.com", "www.sephora.fr", "www.siriusxm.com", "www.statsperform.com",
	"www.swarovski.com", "www.trivago.com", "www.trivago.hk", "www.trivago.jp",
	"www.weatherford.com",
}

const (
	siteCutFor = 24 * time.Hour  // how long a name that was cut off is not asked for
	siteBehind = time.Second     // how soon after a hello the cut begins, at the most
	siteTries  = 3               // hellos in the name a client was given before others get a turn
	siteKept   = time.Minute * 5 // how long a hello is remembered
)

var siteLong = time.Minute / 2 // a silence behind an answered hello that lasts so long is no accident (tests shorten it)

// Sites is the scoreboard of the names that hellos ask for, of the servers' further ports, and of which
// takes a handshake in thirds, for the clients and probes that share it.
type Sites struct {
	// Save, if set before the first client starts, is given what the next run should Know, when
	// that has changed.
	Save func(SitesKnown)

	mu     sync.Mutex
	known  SitesKnown
	doubt  string               // a name that may be cut off: not asked for meanwhile
	once   map[string]time.Time // names that were in doubt before, with no more to be said against them (again)
	hellos []siteHello
	save   sync.Mutex
}

type SitesKnown struct {
	Cut   map[string]time.Time `json:"cut,omitempty"`   // names, and when each was cut off
	Ports map[string][]uint16  `json:"ports,omitempty"` // by server: its ports, the one that last answered first
	// Thirds is, by the address of a server that reads a handshake in thirds (crypto.CapThirds), the one
	// that this machine sent from when datagrams as long as those last passed both ways.
	Thirds map[string]string `json:"thirds,omitempty"`
}

type siteHello struct {
	to       netip.AddrPort
	name     string
	at       time.Time
	answered bool
}

// Know adds what an earlier run knew.
func (s *Sites) Know(k SitesKnown) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.known = SitesKnown{Cut: maps.Clone(k.Cut), Ports: maps.Clone(k.Ports), Thirds: maps.Clone(k.Thirds)}
}

// Cut is the names that are cut off, and when they were.
func (s *Sites) Cut() map[string]time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := maps.Clone(s.known.Cut)
	maps.DeleteFunc(cut, func(_ string, at time.Time) bool { return time.Since(at) > siteCutFor })
	return cut
}

// names is what to ask server for, the first first: the name the client was given, if any, and
// from its siteTries-th hello in a row without an answer on the others too; and else those it
// knows, in an order that the password draws for each server, so that all who come there ask for
// the same few and nobody else can tell which.
func (s *Sites) names(given string, psk []byte, server netip.AddrPort, unanswered int) []string {
	cut, doubt := map[string]time.Time(nil), ""
	if s != nil {
		cut = s.Cut()
		s.mu.Lock()
		doubt = s.doubt
		s.mu.Unlock()
	}
	off := func(name string) bool { _, is := cut[name]; return is || name == doubt }
	if given != "" && !off(given) && unanswered < siteTries {
		return []string{given}
	}
	draw := func(name string) string {
		h := hmac.New(sha256.New, psk)
		h.Write([]byte("site " + server.String() + " " + name))
		return string(h.Sum(nil))
	}
	all := slices.Clone(siteNames)
	slices.SortFunc(all, func(a, b string) int { return cmp.Compare(draw(a), draw(b)) })
	if given != "" {
		all = append([]string{given}, slices.DeleteFunc(all, func(n string) bool { return n == given })...)
	}
	if on := slices.DeleteFunc(slices.Clone(all), off); len(on) > 0 {
		return on
	}
	return all
}

// went notes a hello, and answered that it was.
func (s *Sites) went(to netip.AddrPort, name string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hellos = slices.DeleteFunc(s.hellos, func(h siteHello) bool { return time.Since(h.at) > siteKept })
	s.hellos = append(s.hellos, siteHello{to: to, name: name, at: time.Now()})
}

func (s *Sites) answered(to netip.AddrPort, name string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.hellos) - 1; i >= 0; i-- {
		if h := &s.hellos[i]; h.to == to && h.name == name {
			h.answered = true
			return
		}
	}
}

// behind is the name whose hello went to a place just before the time from which on nothing sent
// there arrives; "" for none. arrived is when the last went that did, the zero time for nothing.
// A hello that has begun the cut is answered itself, as a rule; those after it are not.
func (s *Sites) behind(to netip.AddrPort, arrived, since time.Time) (name string, answered bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.hellos { // in the order they went
		if h.to != to || h.at.After(since) || h.at.Before(arrived.Add(-siteBehind)) {
			continue
		}
		if h.answered || name == "" {
			name, answered = h.name, h.answered
		}
	}
	return name, answered
}

// doubts has a name not asked for until it is refused, or "" doubted in its place.
func (s *Sites) doubts(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.doubt = name
}

// again reports whether a place fell silent behind a hello in a name that was not answered itself
// for the second time in a day. Once it may as well have been the place.
func (s *Sites) again(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	maps.DeleteFunc(s.once, func(_ string, at time.Time) bool { return time.Since(at) > siteCutFor })
	if _, before := s.once[name]; before {
		return true
	}
	if s.once == nil {
		s.once = make(map[string]time.Time)
	}
	s.once[name] = time.Now()
	return false
}

// refuse notes that a name is cut off.
func (s *Sites) refuse(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.known.Cut == nil {
		s.known.Cut = make(map[string]time.Time)
	}
	s.known.Cut[name] = time.Now()
	maps.DeleteFunc(s.known.Cut, func(_ string, at time.Time) bool { return time.Since(at) > siteCutFor })
	s.changed()
}

// refuse has a name that is cut off on the way not asked for any more.
func (c Config) refuse(name string) {
	c.Sites.refuse(name)
	c.notef("nothing arrives behind a hello that asks for %s, on the way to %v: no more is asked for it for a day", name, c.server)
}

// siteName is the site that the next hello asks for.
func (c Config) siteName() string {
	if c.site != "" {
		return c.site
	}
	return c.Sites.names(c.LookName, c.PSK, c.to, 0)[0]
}

// siteOf is the site that the next flow of a path of l's session asks for: the same as its last
// one, unless that was cut off meanwhile. Each path has its own where the server stands for them
// all, as the connections of a page go to several.
func (c Config) siteOf(l *link.Link, path uint8) string {
	names := c.Sites.names(c.LookName, c.PSK, c.server, 0)
	if c.site != "" && slices.Contains(names, c.site) {
		return c.site
	}
	if !l.PeerAnnounced(crypto.CapElsewhere) {
		path = 0
	}
	return names[(c.nth+int(path))%len(names)]
}

// ports is the ports of a server as last kept, and keep keeps them.
func (s *Sites) ports(server netip.AddrPort) []uint16 {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.known.Ports[server.String()]
}

func (s *Sites) keep(server netip.AddrPort, ports []uint16) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Equal(s.known.Ports[server.String()], ports) {
		return
	}
	if s.known.Ports == nil || len(s.known.Ports) > 256 {
		s.known.Ports = make(map[string][]uint16)
	}
	s.known.Ports[server.String()] = ports
	s.changed()
}

// thirds says whether a handshake with server in thirds passes both ways from this machine at from, for
// all that is known. It is another network where it sends from elsewhere.
func (s *Sites) thirds(server netip.Addr, from net.IP) bool {
	if s == nil || from == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.known.Thirds[server.String()] == from.String()
}

// passes notes that it does; from nil: that it does not.
func (s *Sites) passes(server netip.Addr, from net.IP) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at, is := server.String(), ""
	if from != nil {
		is = from.String()
	}
	switch {
	case s.known.Thirds[at] == is:
		return
	case is == "":
		delete(s.known.Thirds, at)
	case s.known.Thirds == nil || len(s.known.Thirds) > 256:
		s.known.Thirds = map[string]string{at: is}
	default:
		s.known.Thirds[at] = is
	}
	s.changed()
}

// changed saves what is known, beside whoever waits. s.mu is held.
func (s *Sites) changed() {
	if s.Save == nil {
		return
	}
	go func() {
		s.save.Lock()
		defer s.save.Unlock()
		s.mu.Lock()
		k := SitesKnown{Cut: maps.Clone(s.known.Cut), Ports: maps.Clone(s.known.Ports), Thirds: maps.Clone(s.known.Thirds)}
		s.mu.Unlock()
		s.Save(k)
	}()
}
