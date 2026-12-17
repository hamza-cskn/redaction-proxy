package launch

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"redactproxy/internal/fsproj"
)

// How often the wait for the containers is shown: redrawn on a terminal,
// a line at a time otherwise.
const (
	ttyEvery   = 200 * time.Millisecond
	plainEvery = 10 * time.Second
)

// showProgress shows the proxy's first projection, read from its progress
// file, until the returned stop is called. On a terminal it redraws one
// line; stop ends that line, so what is printed next starts on its own.
func showProgress(w io.Writer, tty bool, file string, every time.Duration) (stop func()) {
	start, quit, done := time.Now(), make(chan struct{}), make(chan struct{})
	drawn := false
	var first fsproj.Progress // the first progress read, and when
	var firstAt time.Time
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				pr, ok := readProgress(file)
				if ok && firstAt.IsZero() {
					first, firstAt = pr, time.Now()
				}
				left := remaining(first, pr, time.Since(firstAt))
				line := progressLine(pr, ok, time.Since(start), left, tty)
				if tty {
					fmt.Fprintf(w, "\r%s\x1b[K", line)
					drawn = true
				} else {
					fmt.Fprintln(w, line)
				}
			}
		}
	}()
	return func() {
		close(quit)
		<-done
		if drawn {
			fmt.Fprintln(w)
		}
	}
}

// readProgress reads the proxy's progress file; false when there is none
// yet, or what is there is no progress.
func readProgress(file string) (fsproj.Progress, bool) {
	var pr fsproj.Progress
	f, err := os.Open(file)
	if err != nil {
		return pr, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<10))
	if err != nil || json.Unmarshal(b, &pr) != nil || pr.Done < 0 || pr.Total < 0 || pr.Bytes < 0 {
		return fsproj.Progress{}, false
	}
	return pr, true
}

// remaining guesses the time the projection still takes from the files
// done in since since first: -1 while there is too little to go on.
func remaining(first, pr fsproj.Progress, since time.Duration) time.Duration {
	n := pr.Done - first.Done
	if n <= 0 || since < 2*time.Second {
		return -1
	}
	return time.Duration(float64(since) * float64(max(pr.Total-pr.Done, 0)) / float64(n))
}

// left is the remaining time for the line: "~1m04s left", or
// "estimating" while it isn't known.
func left(d time.Duration) string {
	if d < 0 {
		return "estimating"
	}
	return "~" + took(d) + " left"
}

// progressLine is the line that shows pr: with a bar on a terminal. Before
// the proxy reports, it shows the time spent; after, the time left.
func progressLine(pr fsproj.Progress, ok bool, elapsed, remain time.Duration, tty bool) string {
	if !ok {
		if tty {
			return "starting the proxy  " + took(elapsed)
		}
		return "starting the proxy (" + took(elapsed) + ")"
	}
	done := min(pr.Done, pr.Total)
	pct := 100
	if pr.Total > 0 {
		pct = done * 100 / pr.Total
	}
	counts := fmt.Sprintf("%s/%s files", thousands(done), thousands(pr.Total))
	if !tty {
		return fmt.Sprintf("scanning workspace: %d%%, %s, %s (%s)", pct, counts, megabytes(pr.Bytes), left(remain))
	}
	const width = 20
	n := pct * width / 100
	bar := strings.Repeat("#", n) + strings.Repeat("-", width-n)
	return fmt.Sprintf("scanning workspace [%s] %3d%%  %s  %s  %s", bar, pct, counts, megabytes(pr.Bytes), left(remain))
}

// took is a duration to the second: 6s, 1m04s.
func took(d time.Duration) string {
	s := int(d.Round(time.Second) / time.Second)
	if s < 60 {
		return fmt.Sprintf("%ds", s)
	}
	return fmt.Sprintf("%dm%02ds", s/60, s%60)
}

// thousands writes n with commas: 8,400.
func thousands(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func megabytes(b int64) string {
	if b >= 1e9 {
		return fmt.Sprintf("%.1f GB", float64(b)/1e9)
	}
	return fmt.Sprintf("%d MB", b/1e6)
}
