package fsproj

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"redactproxy/internal/detect"
	"redactproxy/internal/testkit"
)

// Git splits a file at each byte that is a line break, whatever the file is in,
// and prints what stands between them. Each of these lines has its place in the
// text that is read.
func TestLinesOfAVersion(t *testing.T) {
	long := "// Bağlantı ayarları\r\nşifre = \"çok gizli\"\n\n\tson satır: ığüşöç 10"
	for name, c := range encodings {
		wide := c.width() > 1
		for _, text := range []string{long, long + "\n", "\n", "bir ığ", long + "\nĊ Ā ਊ"} {
			if wide {
				text = "\uFEFF" + text
			} else if c == encTurkish {
				text = strings.TrimSuffix(text, "\nĊ Ā ਊ") // where a line break is one of the bytes
			}
			b := []byte(in(t, c, text))
			v, ok := ReadVersion(b)
			if !ok || v.enc != c && !utf8.Valid(b) {
				t.Fatalf("%s: %q is read otherwise (as text: %v)", name, text, ok)
			}
			raw := bytes.Split(b, []byte("\n"))
			if v.Lines() != len(raw) {
				t.Fatalf("%s: %q has %d lines, git counts %d", name, text, v.Lines(), len(raw))
			}
			at := 0
			for n := range raw {
				line, s, e := v.Line(n)
				if want := bytes.TrimSuffix(raw[n], []byte("\r")); !bytes.Equal(line, want) {
					t.Errorf("%s: line %d is %q, want %q", name, n, line, want)
				}
				if s < at || e < s || strings.Trim(v.Text[at:s], "\r\n") != "" {
					t.Errorf("%s: line %d is at %d-%d, the one before ended at %d", name, n, s, e, at)
				}
				if at = e; wide {
					continue // it begins and ends in the middle of a character
				}
				for i := range len(line) + 1 { // git cuts the place of a hunk between two characters
					if utf8.Valid(b) && !utf8.Valid(line[:i]) {
						continue
					}
					if from, end, ok := v.Begins(n, line[:i]); !ok || from != s || v.Text[s:end] != v.enc.text(line[:i]) {
						t.Errorf("%s: %q is at %q", name, line[:i], v.Text[from:end])
					}
				}
				if _, _, ok := v.Begins(n, append(bytes.Clone(line), 'x')); ok || v.Text[s:e] != v.enc.text(line) {
					t.Errorf("%s: line %d is %q in the text, %q in the file", name, n, v.Text[s:e], line)
				}
			}
			if strings.Trim(v.Text[at:], "\r\n") != "" {
				t.Errorf("%s: %q is in no line", name, v.Text[at:])
			}
		}
	}
	for _, b := range []string{"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\n"} {
		if _, ok := ReadVersion([]byte(b)); ok {
			t.Errorf("%q is a text", b)
		}
	}
}

// What git prints of no file is text too, and git doesn't say in which encoding.
func TestLinesOfNoVersion(t *testing.T) {
	turkish := in(t, encTurkish, "Şifre değişti")
	for in, want := range map[string]string{
		"":                "",
		"Şifre değişti\n": "Şifre değişti\n",
		turkish:           "Şifre değişti",
		"commit 1\n\n    " + turkish + "\nÇay\n\n": "commit 1\n\n    Şifre değişti\nÇay\n\n",
	} {
		if got := ReadLines([]byte(in)); got != want {
			t.Errorf("%q is read as %q, want %q", in, got, want)
		}
	}
}

// A line in another encoding than the file says nothing to the rules, and all to
// somebody who reads it as it was written.
func TestVersionInTheOpen(t *testing.T) {
	pw := testkit.Entropy(20, 9450)
	e := newRig(t, false, nil).eng
	for _, tc := range []struct {
		text string // of a file in UTF-16, and then lines that a shell added
		more string
		want bool
	}{
		{"Write-Host 'the build goes on'\r\n", "$env:PASSWORD = '" + pw + "'\r\n", true},
		{"Write-Host 'the build goes on'\r\n", "Write-Host 'and on'\r\n", false},
		{"Write-Host 'the build goes on'\r\n", "", false},
	} {
		v, ok := ReadVersion([]byte(in(t, encUTF16LE, strings.Repeat(tc.text, 20)) + tc.more + strings.Repeat(" ", len(tc.more)%2)))
		if !ok {
			t.Fatal("it is no text")
		}
		if open, err := v.InTheOpen(e, "build.ps1", v.Text, detect.ProfileDefault, detect.NoPlaces); err != nil || open != tc.want {
			t.Errorf("%q: %v, %v, want %v", tc.more, open, err, tc.want)
		}
	}
}
