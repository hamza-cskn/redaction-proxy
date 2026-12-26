package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"

	"redactproxy/internal/window"
)

// screen is a terminal that text is folded for, at words; what is no
// terminal gets it as it is.
type screen struct{ f *os.File }

func (s screen) Write(p []byte) (int, error) {
	width := 0
	if terminal(s.f) {
		width, _, _ = term.GetSize(int(s.f.Fd()))
	}
	if _, err := io.WriteString(s.f, fold(string(p), width)); err != nil {
		return 0, err
	}
	return len(p), nil
}

var (
	// hangRE is what the rest of a line stands under: an answer to a question,
	// an answered one's number, a step ("1 of 9"), the name of a check, "fix:".
	hangRE = regexp.MustCompile(`^(?:  [a-z]+ \d+ +|  \d+: | +\d+ of \d+ +|\S+ {2,}|\s*fix: )`)
	// commandRE is a command inside a sentence. It stays in one piece, to be
	// copied.
	commandRE = regexp.MustCompile(`\b(?:sudo|redactproxy|docker|export|npm) [^,;:()]*`)
)

// fold breaks what is longer than width at a space. A line that two spaces
// begin is a command to be copied and stays whole.
func fold(text string, width int) string {
	if width < 20 { // none, or too narrow to gain anything
		return text
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		hang := utf8.RuneCountInString(hangRE.FindString(line))
		if utf8.RuneCountInString(line) <= width || strings.ContainsFunc(line, unicode.IsControl) || hang == 0 && strings.HasPrefix(line, "  ") {
			continue
		}
		if hang > width/2 {
			hang = 0
		}
		const stay = "\u00a0" // stands for a space that isn't broken at
		line = commandRE.ReplaceAllStringFunc(line, func(c string) string {
			if utf8.RuneCountInString(c) > width-hang {
				return c
			}
			return strings.ReplaceAll(strings.TrimRight(c, " "), " ", stay) + c[len(strings.TrimRight(c, " ")):]
		})
		lines[i] = strings.ReplaceAll(foldLine(line, width, hang), stay, " ")
	}
	return strings.Join(lines, "\n")
}

func foldLine(line string, width, hang int) string {
	var out []string
	rest := []rune(line)
	for len(rest) > width {
		// The last space that lets the line fit, not one of its beginning.
		at := width
		for at > hang && rest[at] != ' ' {
			at--
		}
		if at == hang { // a word that is longer than a line: the terminal breaks it
			if at = slices.Index(rest[hang:], ' ') + hang; at < hang {
				break
			}
		}
		out = append(out, strings.TrimRight(string(rest[:at]), " "))
		rest = append([]rune(strings.Repeat(" ", hang)), []rune(strings.TrimLeft(string(rest[at:]), " "))...)
	}
	if s := string(rest); strings.TrimSpace(s) != "" || strings.HasSuffix(line, " ") {
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

// byHand is how one types this program's command args, which name a project
// (launch.Target): in the project's folder and by the program's name, where a
// shell finds this very program by it.
func byHand(args []string) string {
	long := window.ShellLine(append([]string{self()}, args...))
	i := slices.Index(args, "-workspace")
	found, err := exec.LookPath("redactproxy")
	if err != nil || i < 0 || i+1 == len(args) || runtime.GOOS == "windows" {
		return long
	}
	workspace := args[i+1]
	a, err := os.Stat(found)
	b, err2 := os.Stat(self())
	if err != nil || err2 != nil || !os.SameFile(a, b) {
		return long
	}
	folder := window.ShellLine([]string{workspace})
	if home, err := os.UserHomeDir(); err == nil {
		if in, err := filepath.Rel(home, workspace); err == nil && in != "." && in != ".." && !strings.HasPrefix(in, "../") {
			folder = "~/" + window.ShellLine([]string{in})
		}
	}
	return "cd " + folder + " && " + window.ShellLine(append([]string{"redactproxy"}, slices.Delete(slices.Clone(args), i, i+2)...))
}
