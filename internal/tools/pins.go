package tools

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// pin is a version that a file names for the people who work on a project,
// and how far below the root that file lies.
type pin struct {
	v     version
	depth int
	style string // what follows the numbers, where that says something: "-otp-27"
}

// pinned are the versions that .tool-versions (asdf's) and mise.toml name for
// a tool, by any of its names there.
func (p *project) pinned(names ...string) []pin {
	if p.pins == nil {
		p.pins = map[string][]pin{}
		for _, f := range p.all(".tool-versions", "mise.toml", ".mise.toml") {
			read := toolVersions
			if f.kind != ".tool-versions" {
				read = miseTools
			}
			for name, value := range read(f.text) {
				p.pins[name] = appendPin(p.pins[name], value, f.depth)
			}
		}
	}
	var pins []pin
	for _, name := range names {
		pins = append(pins, p.pins[name]...)
	}
	return byDepth(pins)
}

// appendPin adds the version that a value names, if it names one: "latest",
// "lts" and "system" don't.
func appendPin(pins []pin, value string, depth int) []pin {
	// Java's makers stand in front: temurin-21.0.5+11.
	value = makerRE.ReplaceAllString(strings.TrimSpace(value), "")
	v, ok := parseVersion(value)
	if !ok {
		return pins
	}
	_, rest, _ := strings.Cut(value, "-")
	return append(pins, pin{v: v, depth: depth, style: rest})
}

var makerRE = regexp.MustCompile(`^(?:temurin|adoptopenjdk|openjdk|corretto|zulu|liberica|microsoft|oracle|graalvm(?:-community)?|sapmachine|semeru(?:-openj9)?|jdk|cpython|python|go|node|ruby|rust|php)-?`)

// toolVersions reads .tool-versions: "nodejs 22.14.0", the version to use
// first and those that do as well behind it.
func toolVersions(text string) map[string]string {
	tools := map[string]string{}
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, "#")
		if f := strings.Fields(line); len(f) > 1 {
			tools[f[0]] = f[1]
		}
	}
	return tools
}

// miseTools reads the [tools] of a mise.toml: go = "1.27", python = ["3.12",
// "3.11"], node = { version = "22" }.
func miseTools(text string) map[string]string {
	tools := map[string]string{}
	for _, e := range toml(text) {
		if e.table == "tools" {
			tools[strings.TrimPrefix(e.key, "core:")] = firstString(e.value)
		} else if name, ok := strings.CutPrefix(e.table, "tools."); ok && e.key == "version" {
			tools[name] = firstString(e.value)
		}
	}
	return tools
}

// byDepth has the pins nearest to the root first, of the same depth the
// highest.
func byDepth(pins []pin) []pin {
	slices.SortStableFunc(pins, func(a, b pin) int {
		return cmp.Or(cmp.Compare(a.depth, b.depth), b.v.compare(a.v))
	})
	return pins
}

// patterns say where a file of some kind names a version: in a pattern's first group.
type patterns map[string]*regexp.Regexp

// named are the versions that the first n matches in each file name, or all of them (-1).
func (p *project) named(at patterns, n int) (pins []pin) {
	p.match(at, n, func(f file, s string) { pins = appendPin(pins, s, f.depth) })
	return pins
}

// asked are the ranges that the files allow, of those that name one.
func (p *project) asked(at patterns) (allowed []limits) {
	p.match(at, 1, func(_ file, s string) { allowed = append(allowed, parseLimits(s, plain)) })
	return allowed
}

func (p *project) match(at patterns, n int, fn func(f file, s string)) {
	for _, f := range p.files {
		if re := at[f.kind]; re != nil {
			for _, m := range re.FindAllStringSubmatch(f.text, n) {
				fn(f, m[1])
			}
		}
	}
}

// versionsOf are the pins' versions.
func versionsOf(pins []pin) (vs []version) {
	for _, p := range pins {
		vs = append(vs, p.v)
	}
	return vs
}

// versionFiles are the pins of files that hold a version and nothing else:
// .python-version, .nvmrc. The first line counts: it is what the tools use
// that take one.
func (p *project) versionFiles(kinds ...string) []pin {
	var pins []pin
	for _, f := range p.all(kinds...) {
		for line := range strings.Lines(f.text) {
			line, _, _ = strings.Cut(line, "#")
			if line = strings.TrimSpace(line); line != "" {
				pins = appendPin(pins, line, f.depth)
				break
			}
		}
	}
	return byDepth(pins)
}
