// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
)

// A path outlives its flows. The network may end one at any moment: a translator forgets it, the
// line that it was hashed to fails, or somebody on the way lets a flow have so many datagrams and
// then none. What was measured of the path stands, and it goes on by the next.
//
// How far a flow got, both ends know by the numbers of its datagrams, those of either way together. Where one was cut, that is
// the credit of those like it. The end that opens them says so to the other (crypto.CapCredit), and either has half: what the
// other has under way it could not know. The next is there before the last beat has gone.
type flow struct {
	credit atomic.Int32 // how many datagrams one carries, for all that is known; 0: any number
	marked atomic.Bool  // mark is set

	mu      sync.Mutex
	out, in uint64 // the counter of the first datagram on it, and how many had come on the path before,
	of      uint64 // of how many that went
	had     uint64 // how many of this end's the peer had then, which is known
	settled bool   // by its first report on this flow,
	has     uint64 // and how many it has by its last
	mark    int    // at how many datagrams it is looked at (FlowDue): of those that have gone one way, or,
	through bool   // of those that got through, both ways together

	// Of the flow before it: how many of the peer's came, and of this end's the peer had when it began.
	came, prior uint64
}

const (
	creditMost = 1<<16 - 1
	creditKept = 4 // at the least, and a fifth: for reports and questions, a virtual channel that asks nobody whether it may go
)

// OnTrial is the credit of a flow that nothing is known of where others are cut: nothing goes on it but what measures it.
const OnTrial = 1

// Spends is how many datagrams an end sends on a flow with so much credit, of what it has a choice to send.
func Spends(credit int) int { return max((credit-max(credit/5, creditKept))/2, 1) }

// flowTold takes how many of this end's packets had come to the peer by the path when that with counter ctr did.
func (l *Link) flowTold(path uint8, ctr, packets uint64) {
	f := &l.paths[path].flow
	f.mu.Lock()
	f.has = max(f.has, packets)
	if !f.settled && ctr >= f.out {
		f.had, f.settled = max(f.had, packets-min(packets, ctr-f.out+1)), true // some had not been told of
	}
	f.mu.Unlock()
	if f.marked.Load() {
		l.watermark(path)
	}
}

// cameOn is how many of the peer's packets have come by the path, and of how many that went, by their numbers.
func (l *Link) cameOn(path uint8) (in, of uint64) {
	l.rmu.Lock()
	defer l.rmu.Unlock()
	p := l.paths[path]
	if p.pkts > 0 {
		of = crypto.ParseCounter(p.high).Number + 1
	}
	return p.pkts, of
}

// flowBegins opens an epoch: the path has another flow from now on.
func (l *Link) flowBegins(path uint8) {
	f, out := &l.paths[path].flow, l.sess.Sealed(path)
	in, of := l.cameOn(path)
	f.mu.Lock()
	f.prior, f.came = f.had, in-f.in
	f.out, f.in, f.of, f.had, f.settled = out, in, of, f.has, false
	f.mu.Unlock()
	l.rmu.Lock()
	ended := l.paths[path].in.Skip()
	l.rmu.Unlock()
	if ended {
		l.paths[path].est.SkipOutage()
	}
	if f.credit.Load() > 0 {
		l.lend(path)
	}
}

// lend has the path's account take no more than this end's share of the flow's credit.
func (l *Link) lend(path uint8) {
	f, n := &l.paths[path].flow, 0
	if credit := int(f.credit.Load()); credit > 0 {
		n = Spends(credit)
	}
	f.mu.Lock()
	l.paths[path].est.Lend(f.out, n)
	f.mu.Unlock()
	l.doorbell()
}

// Credit says how many datagrams a flow of the path carries, both ways together, 0 for any number. The peer is told.
func (l *Link) Credit(path uint8, credit int) {
	if credit = min(credit, creditMost); l.paths[path].flow.credit.Swap(int32(credit)) == int32(credit) {
		return
	}
	l.lend(path)
	if !l.Has(crypto.CapCredit) {
		return
	}
	var v []byte
	for i, p := range l.paths {
		if n := p.flow.credit.Load(); n > 0 {
			v = binary.BigEndian.AppendUint16(append(v, uint8(i)), uint16(n))
		}
	}
	l.declare(frame.FieldCredit, v)
}

// credited takes what the peer says of that.
func (l *Link) credited(v []byte) {
	var credit [crypto.MaxPaths]int32
	for ; len(v) >= 3; v = v[3:] {
		if v[0] < crypto.MaxPaths {
			credit[v[0]] = int32(binary.BigEndian.Uint16(v[1:]))
		}
	}
	for i, n := range credit {
		if l.paths[i].flow.credit.Swap(n) != n {
			l.lend(uint8(i))
		}
	}
}

// Mark has PathNews tell once n datagrams have gone on the path's flow one way or the other, or, through, have got through on
// it, both ways together (FlowDue). 0: never.
func (l *Link) Mark(path uint8, n int, through bool) {
	f := &l.paths[path].flow
	f.mu.Lock()
	f.mark, f.through = n, through
	f.marked.Store(n > 0)
	f.mu.Unlock()
	l.flowsDue.And(^(uint32(1) << path))
}

// watermark looks whether the path's flow has come to its mark.
func (l *Link) watermark(path uint8) {
	f, out := &l.paths[path].flow, l.sess.Sealed(path)
	in, of := l.cameOn(path)
	f.mu.Lock()
	n := f.carried(in)
	if !f.through { // what was lost on the way counts too
		n = max(of-f.of, out-f.out)
	}
	due := f.mark > 0 && n >= uint64(f.mark)
	if due {
		f.mark = 0
		f.marked.Store(false)
	}
	f.mu.Unlock()
	if due {
		l.flowsDue.Or(1 << path)
		l.ps.news.Tell()
	}
}

// FlowDue reports, once, that the path's flow has come to its mark.
func (l *Link) FlowDue(path uint8) bool {
	bit := uint32(1) << path
	return l.flowsDue.Load()&bit != 0 && l.flowsDue.And(^bit)&bit != 0
}

// Carried is how many datagrams have got through on the path's flow.
func (l *Link) Carried(path uint8) int {
	f := &l.paths[path].flow
	in, _ := l.cameOn(path)
	f.mu.Lock()
	defer f.mu.Unlock()
	return int(f.carried(in))
}

// carried is that, of the peer's so many having come by the path. What it says of this end's is of the flow before, too, until it
// is settled.
func (f *flow) carried(in uint64) uint64 {
	if in -= f.in; f.settled {
		in += f.has - min(f.had, f.has)
	}
	return in
}

// CarriedBeside is the most that the flow of another path has, of those that take what traffic there is and are not known to
// be cut soon.
func (l *Link) CarriedBeside(path uint8) (most int) {
	ps, now := &l.ps, time.Now()
	apart, alone := ps.apart.Load()-1, ps.alone.Load()
	for i, p := range l.paths {
		if i == int(path) || (int32(i) == apart) != alone || p.flow.credit.Load() > 0 {
			continue
		}
		ps.mu.Lock()
		goes := ps.send[i].open && !ps.deadLocked(i, now)
		ps.mu.Unlock()
		if goes {
			most = max(most, l.Carried(uint8(i)))
		}
	}
	return most
}

// FlowSilent reports whether nothing that goes on the path arrives any more, by whatever way others do: chance
// alone would have it so one time in a hundred, which is enough to open another flow.
func (l *Link) FlowSilent(path uint8) bool {
	ps := &l.ps
	ps.mu.Lock()
	defer ps.mu.Unlock()
	_, ok := ps.send[path].silentLocked(time.Now(), doubted)
	return ok
}

// FlowOver says that what goes on path from the next datagram on goes by another flow, the one it had having fallen
// silent.
func (l *Link) FlowOver(path uint8) {
	ps := &l.ps
	ps.mu.Lock()
	s := &ps.send[path]
	s.asked, s.dead, s.mute = 0, false, false
	s.unackedSince.Store(0)
	s.dueFrom.Store(0)
	ps.mu.Unlock()
	if bit := uint32(1) << path; ps.timed.Load()&^bit != 0 {
		ps.timed.And(^bit) // what streams have on their way there goes by the others
	}
	l.paths[path].est.SkipOutage()
}

// AskCut returns a datagram that goes first on a path's new flow, and finds out whether the one before was cut
// (LastFlow), from a peer that has crypto.CapProbed: it was, if of asked, which went there at the same moment, none has
// come. An outage takes from both.
func (l *Link) AskCut(path uint8, asked [][]byte) []byte {
	return l.AskAfter(asked, func(came bool) {
		if !came {
			l.flowsCut.Or(1 << path)
		}
		l.flowsTold.Or(1 << path)
		l.ps.news.Tell()
	})
}

// LastFlow says, once it is known, whether the flow that the path had before this one was cut, and how many datagrams it
// had carried.
func (l *Link) LastFlow(path uint8) (carried int, cut, known bool) {
	bit := uint32(1) << path
	if l.flowsTold.Load()&bit == 0 || l.flowsTold.And(^bit)&bit == 0 {
		return 0, false, false
	}
	f := &l.paths[path].flow
	f.mu.Lock()
	defer f.mu.Unlock()
	return int(f.came + f.had - min(f.prior, f.had)), l.flowsCut.And(^bit)&bit != 0, true
}

// doorbell tells those who wait on an account (OnReport) that more may go.
func (l *Link) doorbell() {
	if fs := l.onReport.Load(); fs != nil {
		for _, f := range *fs {
			(*f)()
		}
	}
}
