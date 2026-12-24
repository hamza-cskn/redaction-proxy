// Package tools finds out which languages and tools a project needs, and in
// which version, from the files that say so to the project's own people: go.mod,
// .python-version, package.json. The answer is Dockerfile lines for the
// sandbox's image, which redactproxy launch builds (launch.Launch).
//
// The agent in the sandbox can write every one of these files. So nothing of
// their text gets into the lines: only numbers do (version), and what this
// program knows itself.
package tools

import (
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
)

// Need is a tool that a project needs and the sandbox's base doesn't have.
type Need struct {
	Tries []Try  // the ways to bring it, the best one first
	MB    int    // to download, about
	of    string // the language, as own has it
}

// Try is one way to bring a tool.
type Try struct {
	Name  string   // as people call it: "Go 1.26"
	Lines []string // Dockerfile lines; none: this program knows no way
}

// leftRE is what the lines of some ways say of a part that they leave out, as
// Docker's builder hands it on.
var leftRE = regexp.MustCompile(`(?m)^(?:#\d+ [\d.]+ )?no ([\w.+-]+)$`)

// Left are the parts that a way which worked has left out, from what it said.
func (t Try) Left(said string) (names []string) {
	known := words(strings.Join(t.Lines, " "))
	for _, m := range leftRE.FindAllStringSubmatch(said, -1) {
		// "for p in a b;" ends the last one's word.
		if name := m[1]; (known[name] || known[name+";"]) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

func (n *Need) try(name string, lines ...string) {
	n.Tries = append(n.Tries, Try{Name: name, Lines: lines})
}

// home is the home directory in the sandbox, a volume: what a user of a
// language installs for themselves goes there.
const home = "/home/sandbox"

// finders know one tool each. Their order is that of the layers: what is
// large stands first, so that projects share it.
var finders = []func(*project) []Need{one(golang), one(java), one(dotnet), one(rust), ruby, elixir, php, python, gcc, other, node, debian, pythonTools, nodeTools}

func one(f func(*project) *Need) func(*project) []Need {
	return func(p *project) []Need {
		if n := f(p); n != nil {
			return []Need{*n}
		}
		return nil
	}
}

// Find returns what the project in dir needs.
func Find(dir string) ([]Need, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return find(r.FS()), nil
}

func find(fsys fs.FS) []Need {
	p := read(fsys, false)
	if !p.told() {
		p = read(fsys, true) // a project of examples
	}
	var ns []Need
	for _, f := range finders {
		ns = append(ns, f(p)...)
	}
	return ns
}

// codeAlone reports whether there is source code of a language that no file
// describes: some in the root, or nothing in the project that tells of a tool.
func (p *project) codeAlone(ext string) bool {
	return p.top[ext] || p.code[ext] > 0 && !p.told()
}

// nearestTo are the versions to try for one that is named: itself, and the
// newest that this program knows of. The image of a version that is newer
// still may be there or not.
func nearestTo(named, newest version) []version {
	return slices.CompactFunc([]version{named, newest}, func(a, b version) bool { return a.compare(b) == 0 })
}
