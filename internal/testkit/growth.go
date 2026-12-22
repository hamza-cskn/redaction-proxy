package testkit

import "time"

// MostGrowth is between what Growth returns for work whose time grows with its
// size, and for one that grows with the square of it. A pattern is matched
// another way in a text of some ten thousand bytes, and may be slower there.
const MostGrowth = 10

// Growth returns how many times as long the work takes with four times as much
// of it: 4 when the time grows with the size, 16 when it grows with its square.
// work gets a size and returns what is timed. What is slow with less is not
// tried with size: it could take an hour.
//
// The machine may be busy with other things, and what takes longer is held up
// more often. So the small one is timed four times over, which is as long; each
// counts with its best time, and what looks bad is measured again.
func Growth(size int, work func(size int) func()) (by float64) {
	took := func(f func(), times int) time.Duration {
		start := time.Now()
		for range times {
			f()
		}
		return max(time.Since(start), time.Microsecond)
	}
	n := size / 16
	small := work(n)
	for ; n < size && took(small, 1) < time.Duration(n)*3*time.Microsecond; small = work(n) {
		n *= 4
	}
	large := work(4 * n)
	a, b := took(small, 4), took(large, 1)
	for start := time.Now(); ; a, b = min(a, took(small, 4)), min(b, took(large, 1)) {
		if by = 4 * float64(b) / float64(a); by < MostGrowth || time.Since(start) > 3*time.Second {
			return by
		}
	}
}
