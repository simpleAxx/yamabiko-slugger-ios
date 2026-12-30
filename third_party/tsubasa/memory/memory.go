// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package memory says how much of it this program holds, and may.
package memory

import (
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync/atomic"
	"time"
)

const (
	early = 4 << 20 // the collector begins so much before the limit: while much comes at once it goes past its own
	wall  = 7 << 20 // with less than this left nothing new is taken
)

var within atomic.Int64 // Keep's

// Keep has this program keep within n bytes.
func Keep(n int64) {
	within.Store(n)
	debug.SetMemoryLimit(n - early)
}

// Limit is how many bytes this program is told to keep within; math.MaxInt64: it is not told.
func Limit() int64 {
	if n := within.Load(); n > 0 {
		return n
	}
	return debug.SetMemoryLimit(-1)
}

// Short says that they are few, as those of a phone's VPN: the system ends that the moment it
// passes 50 MB. What each of many connections may hold is less then, for together they hold as
// much as there are of them.
func Short() bool { return Limit() < 128<<20 }

// Live is what was in use when garbage was last collected.
func Live() uint64 { return read("/gc/heap/live:bytes")[0].Value.Uint64() }

// Held is what this program has of the system's memory, by the count that the limit is on.
func Held() uint64 {
	of := read("/memory/classes/total:bytes", "/memory/classes/heap/released:bytes")
	return of[0].Value.Uint64() - of[1].Value.Uint64()
}

// Room is how many more bytes may come into use within the limit: what is left of it by what is
// in use, by stacks, by what lies between one thing and the next and by the runtime's own, less a
// sixteenth for garbage: with nothing to go round in the collector runs all the time. It is full
// if it would be past the limit without any, or the system says that hardly any is left (From).
func Room() (left uint64, full bool) {
	if of := system.Load(); of != nil && credit.Load() < 0 && (*of)() < wall {
		return 0, true
	}
	of := read("/memory/classes/total:bytes", "/memory/classes/heap/released:bytes", "/memory/classes/heap/objects:bytes",
		"/memory/classes/heap/free:bytes", "/gc/heap/live:bytes")
	at := func(i int) int64 { return int64(of[i].Value.Uint64()) }
	beside := at(0) - at(1) - at(2) - at(3)
	n := Limit() - beside - at(4)
	return uint64(max(n-Limit()/16, 0)), n < 0
}

// The system's count of what is left to this process (From), and what may come in until it is asked again.
var (
	system     atomic.Pointer[func() int64]
	credit     atomic.Int64
	collecting atomic.Bool
)

// From has Take ask of, which is how many more bytes the system lets this process have; nil: nobody.
func From(of func() int64) {
	credit.Store(0)
	if of == nil {
		system.Store(nil)
		return
	}
	system.Store(&of)
}

// Take says whether n more bytes may be kept. A phone's system ends its VPN the moment that it goes over, and what the
// collector knows is as old as its last round: in that time all that the phone has open begins anew, when the VPN has
// started or the network is another, and that is ten megabytes. So the system is asked, and again once a quarter of
// what was left before the wall, its almost_full, has come in. What is refused is as lost: whoever sent it sends it again.
func Take(n int) bool { return take(n, wall) }

// Skid is Take for what is on its way already and may close a gap that much waits behind: a quarter of what is left at
// the wall is for that alone.
func Skid(n int) bool { return take(n, wall/4*3) }

func take(n int, least int64) bool {
	of := system.Load()
	if of == nil || credit.Add(-int64(n)) >= 0 {
		return true
	}
	left := (*of)()
	if left > wall {
		credit.Store((left - wall) / 4)
	}
	if left > least {
		return true
	}
	if collecting.CompareAndSwap(false, true) { // with nothing coming in it would not begin by itself
		go debug.FreeOSMemory()
		time.AfterFunc(100*time.Millisecond, func() { collecting.Store(false) })
	}
	return false
}

// Full says that memory is short, and there is none. It is backpressure: what comes anew is to wait.
func Full() bool {
	if !Short() {
		return false
	}
	_, full := Room()
	return full
}

func read(names ...string) []metrics.Sample {
	of := make([]metrics.Sample, len(names))
	for i, name := range names {
		of[i].Name = name
	}
	metrics.Read(of)
	return of
}

// EachCollection has f called after each collection of garbage until stop. The nearer the limit
// the more often they come.
func EachCollection(f func()) (stop func()) {
	var over atomic.Bool
	var next func()
	next = func() {
		runtime.SetFinalizer(&struct{ _ *int }{}, func(any) {
			if !over.Load() {
				f()
				next()
			}
		})
	}
	next()
	return func() { over.Store(true) }
}
