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
// more often. So the time is the processor's (Spent), and the small one is timed
// four times over, which is as long. Each counts with its best time, and what is
// not below most is measured again.
//
// The garbage collector waits meanwhile. In a small program it starts whenever
// a few megabytes are used, and goes through all that is in use then: a list
// that grows with the size makes it do so more often, and with more each time.
func Growth(size int, most float64, work func(size int) func()) (by float64) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(1 << 30)) // it works again above that
	took := func(f func(), times int) time.Duration {
		runtime.GC()
		start := Spent()
		for range times {
			f()
		}
		return max(Spent()-start, time.Microsecond)
	}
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
	a, b := took(small, 4*times), took(large, times)
	for start := Spent(); ; a, b = min(a, took(small, 4*times)), min(b, took(large, times)) {
		if by = 4 * float64(b) / float64(a); by < most || Spent()-start > 3*time.Second {
			return by
		}
	}
}
