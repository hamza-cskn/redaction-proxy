package main

import (
	"bufio"
	"context"
	"errors"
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
type lines struct {
	r *bufio.Reader
	// reading is what a call that gave up is still waiting for: the next one's
	// answer, not nobody's.
	reading chan line
}

type line struct {
	text string
	err  error
}

func typedIn(r io.Reader) *lines { return &lines{r: bufio.NewReader(r)} }

// next returns the next line; false once the input ends or ctx is done.
func (l *lines) next(ctx context.Context) (string, bool) {
	if l.reading == nil {
		got := make(chan line, 1)
		l.reading = got
		go func() {
			s, err := l.r.ReadString('\n')
			got <- line{s, err}
		}()
	}
	select {
	case <-ctx.Done():
		return "", false
	case g := <-l.reading:
		l.reading = nil
		return strings.TrimSpace(g.text), g.err == nil || g.text != ""
	}
}

// stay asks about a stop that would lose something. Only somebody who answers,
// and not with a yes, keeps the sandbox up: not a second Ctrl-C, nor a terminal
// that is gone.
func (l *lines) stay(ctx context.Context, out io.Writer, question string) bool {
	fmt.Fprint(out, question+" [y/N] ")
	s, ok := l.next(ctx)
	if !ok {
		fmt.Fprintln(out)
	}
	return ok && !isYes(s)
}

func isYes(s string) bool { return strings.EqualFold(s, "y") || strings.EqualFold(s, "yes") }

// yes asks a question whose answer is no unless the user types a yes.
func (l *lines) yes(ctx context.Context, out io.Writer, question string) bool {
	return l.ask(ctx, out, question+" [y/N] ", false)
}

// fine asks a question that Enter alone says yes to: only for what loosens
// nothing.
func (l *lines) fine(ctx context.Context, out io.Writer, question string) bool {
	return l.ask(ctx, out, question+" [Y/n] ", true)
}

// line asks for something that is typed; "" when nobody answers.
func (l *lines) line(ctx context.Context, out io.Writer, question string) string {
	fmt.Fprint(out, question)
	s, _ := l.next(ctx)
	return s
}

// hidden reads a line that the terminal doesn't show. For tests: a pipe has
// nothing to hide.
var hidden = term.ReadPassword

// secret asks for something that isn't shown while it is typed. Ctrl-C ends
// it, and leaves a terminal that shows what is typed.
func secret(ctx context.Context, out io.Writer, question string) (string, error) {
	fd := int(os.Stdin.Fd())
	shows, _ := term.GetState(fd)
	fmt.Fprint(out, question)
	type hiddenLine struct {
		text []byte
		err  error
	}
	got := make(chan hiddenLine, 1)
	go func() {
		b, err := hidden(fd)
		got <- hiddenLine{b, err}
	}()
	defer fmt.Fprintln(out)
	select {
	case <-ctx.Done():
		if shows != nil {
			term.Restore(fd, shows)
		}
		return "", ctx.Err()
	case g := <-got:
		if errors.Is(g.err, io.EOF) { // nobody answers
			g.err = nil
		}
		return strings.TrimSpace(string(g.text)), g.err
	}
}

// ask is false when the input ends: nobody answered.
func (l *lines) ask(ctx context.Context, out io.Writer, question string, enter bool) bool {
	fmt.Fprint(out, question)
	s, ok := l.next(ctx)
	if !ok {
		fmt.Fprintln(out)
		return false
	}
	return s == "" && enter || isYes(s)
}
