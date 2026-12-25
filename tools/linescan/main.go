// linescan ROOT OUT [LIST]: what the rules hide in each text file of the projects in ROOT, by
// itself; with LIST only in the files that it names, one on a line, relative to ROOT. It reads
// the files and runs nothing.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"unicode/utf8"

	"redactproxy/internal/detect"
	"redactproxy/internal/scrub"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

var markerRE = regexp.MustCompile(`__redacted_([a-z]+)_[0-9a-f]+__`)

func main() {
	root := os.Args[1]
	out, err := os.Create(os.Args[2])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(out)
	var mu sync.Mutex
	files := make(chan string, 1000)
	var wg sync.WaitGroup
	for range runtime.NumCPU() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range files {
				lines := scan(root, f)
				mu.Lock()
				for _, l := range lines {
					fmt.Fprintln(w, l)
				}
				mu.Unlock()
			}
		}()
	}
	if len(os.Args) > 3 {
		list, err := os.ReadFile(os.Args[3])
		if err != nil {
			panic(err)
		}
		for _, f := range strings.Fields(string(bytes.ReplaceAll(list, []byte(" "), []byte("\x00")))) {
			files <- filepath.Join(root, strings.ReplaceAll(f, "\x00", " "))
		}
		close(files)
		wg.Wait()
		w.Flush()
		out.Close()
		return
	}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return fs.SkipDir
			}
			return nil
		}
		if i, err := d.Info(); err == nil && i.Mode().IsRegular() && i.Size() > 0 && i.Size() < 16<<20 {
			files <- p
		}
		return nil
	})
	close(files)
	wg.Wait()
	w.Flush()
	out.Close()
}

func scan(root, p string) (out []string) {
	defer func() {
		if r := recover(); r != nil {
			out = append(out, fmt.Sprintf("%s\tPANIC %v", p, r))
		}
	}()
	b, err := os.ReadFile(p)
	if err != nil || bytes.IndexByte(b[:min(len(b), 8192)], 0) >= 0 || !utf8.Valid(b) {
		return nil
	}
	rel, _ := filepath.Rel(root, p)
	_, name, _ := strings.Cut(filepath.ToSlash(rel), "/")
	prof := detect.ProfileDefault
	if scrub.SecretFile(name) {
		prof = detect.ProfileSecretHeavy
	}
	st, err := store.Open(filepath.Join(os.TempDir(), "linescan-none"), bytes.Repeat([]byte{3}, 32), "scan")
	if err != nil {
		return []string{rel + "\tSTORE " + err.Error()}
	}
	e := detect.New(st, detect.Config{})
	res, err := e.RedactFile(name, string(b), prof, store.Origin{Source: store.SourceFile, Ref: name})
	if err != nil {
		return []string{rel + "\tERROR " + err.Error()}
	}
	text := string(b)
	line, from, moved := 1, 0, 0 // where the line of the last place starts, and how much longer text is than res.Text so far
	for _, s := range res.Spans {
		start := s.Start + moved
		end := start + len(s.Real)
		moved = end - s.End
		if start < from || end > len(text) || text[start:end] != s.Real {
			return append(out, rel+"\tERROR the places don't fit the text")
		}
		for {
			n := strings.IndexByte(text[from:start], '\n')
			if n < 0 {
				break
			}
			line, from = line+1, from+n+1
		}
		before, after := text[max(from, start-ahead):start], text[end:min(len(text), end+behind)]
		if start-from > ahead {
			before = "…" + before
		}
		if n := strings.IndexByte(after, '\n'); n >= 0 {
			after = after[:n]
		} else if end+behind < len(text) {
			after += "…"
		}
		shown := markerRE.ReplaceAllString(standin.Markers(st, res.Text[s.Start:s.End]), "<$1>")
		out = append(out, fmt.Sprintf("%s:%d\t%.700q\t%.700q", rel, line, before+s.Real+after, before+shown+after))
	}
	return out
}

// How much of its line is written with each place, before it and behind it.
const ahead, behind = 200, 80
