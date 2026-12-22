package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// terminal reports whether somebody sits at f. A test says yes for a pipe.
var terminal = func(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// lines reads what the user types: the answers to questions first, then the
// console's commands. It is one reader for both, or what was typed ahead
// would be lost between them.
type lines struct{ r *bufio.Reader }

// next returns the next line; false once the input ends or ctx is done.
func (l lines) next(ctx context.Context) (string, bool) {
	type line struct {
		text string
		err  error
	}
	got := make(chan line, 1)
	go func() {
		s, err := l.r.ReadString('\n')
		got <- line{s, err}
	}()
	select {
	case <-ctx.Done():
		return "", false
	case g := <-got:
		return strings.TrimSpace(g.text), g.err == nil || g.text != ""
	}
}

// yes asks a question whose answer is no unless the user types a yes.
func (l lines) yes(ctx context.Context, out io.Writer, question string) bool {
	fmt.Fprint(out, question+" [y/N] ")
	s, ok := l.next(ctx)
	if !ok {
		fmt.Fprintln(out)
	}
	return ok && (strings.EqualFold(s, "y") || strings.EqualFold(s, "yes"))
}
