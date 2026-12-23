package gitexec

import (
	"encoding/binary"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// wideText is s with two or four bytes per character, as UTF-16 and UTF-32 have
// it.
func wideText(o binary.AppendByteOrder, bytes int, s string) string {
	var b []byte
	for _, r := range s {
		if bytes == 4 {
			b = o.AppendUint32(b, uint32(r))
		} else {
			b = o.AppendUint16(b, uint16(r))
		}
	}
	return string(b)
}

// A script that PowerShell wrote is in UTF-16, and the sandbox sees it with its
// values hidden. Git prints it as it is committed, and nothing in those bytes
// reads as a value. So git shows none of it: neither the file as it was, nor
// its lines with who wrote them, nor what changed, if a .gitattributes, which the
// sandbox writes, has them compared as text.
func TestWideTextIsNotShown(t *testing.T) {
	pw, pin, word := testkit.Entropy(24, 8740), "4071", testkit.Word(8741)
	script := func(n string) string {
		return "$user = 'app'\r\n$password = '" + pw + "'\r\n$pin = '" + pin + "'\r\nLogin -Password '" + word + "' -Try " + n + "\r\n"
	}
	for name, in := range map[string]func(string) string{
		"UTF-16":                       inUTF16,
		"UTF-16, the other way":        func(s string) string { return wideText(binary.BigEndian, 2, s) },
		"UTF-16 with a mark":           func(s string) string { return inUTF16("\ufeff" + s) },
		"UTF-32":                       func(s string) string { return wideText(binary.LittleEndian, 4, s) },
		"UTF-32, the other way, marks": func(s string) string { return wideText(binary.BigEndian, 4, "\ufeff"+s) },
	} {
		p := newProjected(t, map[string]string{"a.txt": "a\n"}, func(p *projected) {
			for _, n := range []string{"1", "2"} {
				p.write(p.real, "login.ps1", in(script(n)))
				p.host("add", "-A")
				p.host("commit", "-q", "-m", "login "+n)
			}
			p.write(p.real, "login.ps1", in(script("3")))
		})
		flat := func(s string) string { return strings.ReplaceAll(s, "\x00", "") }
		if got := flat(p.read(p.proj, "login.ps1")); !strings.Contains(got, "$password = '__redacted_") || strings.Contains(got, pw) {
			t.Fatalf("%s: the file in the sandbox: %q", name, got)
		}
		// Git says of such a file that it is binary, and nothing more.
		if r := p.git("diff"); !strings.Contains(r.Stdout, "Binary files a/login.ps1 and b/login.ps1 differ") {
			t.Errorf("%s: git diff: %+v", name, r)
		}
		p.write(p.proj, ".gitattributes", "*.ps1 diff\n")
		for _, args := range []string{"show HEAD:login.ps1", "show HEAD~1:login.ps1", "blame login.ps1", "diff", "diff HEAD~1", "log -p", "show"} {
			r := p.s.git(t, p.proj, strings.Fields(args)...)
			if r.Code != refused || !strings.Contains(r.Stderr, "the output is binary") || r.Stdout != "" {
				t.Errorf("%s: git %s: %+v", name, args, r)
			}
			testkit.AssertNoLeak(t, flat(r.Stdout+r.Stderr), name+": git "+args, pw, word)
		}
	}
}

// The counter-test: zero bytes stand in what else git prints, behind each name
// with -z.
func TestNamesWithZeroBytesAreShown(t *testing.T) {
	files := map[string]string{"a": "1\n", "b": "1\n", "c": "1\n", "main.go": "package main\n", "d/e": "1\n", "d/f": "1\n", "i": "1\n", "j": "1\n"}
	p := newProjected(t, files, nil)
	if got := p.git("ls-files", "-z").Stdout; got != "a\x00b\x00c\x00d/e\x00d/f\x00i\x00j\x00main.go\x00" {
		t.Errorf("ls-files: %q", got)
	}
	for f := range files {
		p.write(p.proj, f, "2\n")
	}
	if got := p.git("diff", "-z", "--name-only").Stdout; strings.Count(got, "\x00") != len(files) {
		t.Errorf("diff: %q", got)
	}
	if got := p.git("status", "-z").Stdout; !strings.HasPrefix(got, " M a\x00 M b\x00") {
		t.Errorf("status: %q", got)
	}
}
