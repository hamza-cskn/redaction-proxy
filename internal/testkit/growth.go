package testkit

import (
	"runtime"
	"runtime/debug"
	"time"
)

// MostGrowth is between what Growth returns for work whose time grows with its
// size, and for one that grows with the square of it. A pattern is matched
// another way in a text of some ten thousand bytes, and may be slower there.
const MostGrowth = 10

// Growth returns how many times as long the work takes with four times as much
// of it: 4 when the time grows with the size, 16 when it grows with its square.
// work gets a size and returns what is timed. What is slow with less is not
// tried with size: it could take an hour.
//
// The machine may be busy with other things, and what takes longer is disturbed
// more often. So the small one is timed four times over, which is as long (Times).
func Growth(size int, most float64, work func(size int) func()) (by float64) {
	defer pauseGC()()
	slow := func(f func(), n int) bool {
		return min(took(f, 1), took(f, 1), took(f, 1)) >= time.Duration(n)*3*time.Microsecond
	}
	n := size / 16
	small := work(n)
	for ; n < size && !slow(small, n); small = work(n) {
		n *= 4
	}
	// What is over before the clock can tell is done more often.
	times := 1
	for took(small, times) < time.Millisecond {
		times *= 4
	}
	large := work(4 * n)
	return 4 * Times(func() { repeat(small, 4*times) }, func() { repeat(large, times) }, most/4)
}

// Times returns how many times as long b takes as a. The time is the processor's
// (Spent). They are timed in turns, since a machine can be slower for a while than
// it was before. Each counts with its best time, and what is not below most is
// measured again, for three seconds.
//
// The garbage collector waits meanwhile. In a small program it starts whenever
// a few megabytes are used, and goes through all that is in use then: a list
// that grows with the size makes it do so more often, and with more each time.
func Times(a, b func(), most float64) (by float64) {
	defer pauseGC()()
	ta, tb := took(a, 1), took(b, 1)
	for start := Spent(); ; ta, tb = min(ta, took(a, 1)), min(tb, took(b, 1)) {
		if by = float64(tb) / float64(ta); by < most || Spent()-start > 3*time.Second {
			return by
		}
	}
}

// pauseGC has the garbage collector wait, and returns what ends that.
func pauseGC() func() {
	percent, limit := debug.SetGCPercent(-1), debug.SetMemoryLimit(1<<30) // it works again above that
	return func() {
		debug.SetMemoryLimit(limit)
		debug.SetGCPercent(percent)
	}
}

func took(f func(), times int) time.Duration {
	runtime.GC()
	start := Spent()
	repeat(f, times)
	return max(Spent()-start, time.Microsecond)
}

func repeat(f func(), times int) {
	for range times {
		f()
	}
}
