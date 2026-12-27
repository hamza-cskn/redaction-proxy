package tools

import (
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
)

// The agent can write all that is read here, and a project can be as large as
// it likes: a start looks at so much of it, and at no more. That is some times
// what the largest real ones have, and takes seconds at the worst.
const (
	maxDepth   = 4 // directories below the root
	maxDirs    = 3000
	maxEntries = 200_000
	maxFiles   = 3000      // read
	maxFile    = 256 << 10 // bytes
	maxLock    = 4 << 20   // of a lock file
	maxText    = 16 << 20  // of all
)

// project is what a project's files tell of its tools.
type project struct {
	files []file          // that tell of a tool (kind), the nearest to the root first
	code  map[string]int  // source files, by their extension
	top   map[string]bool // extensions of those in the root
	paths map[string]int  // files, by path

	pins map[string][]pin // read once: pinned
	pkgs []packageJSON    // packages
}

type file struct {
	dir, name string
	kind      string
	depth     int
	text      string
}

// never are directories of files that a tool put there.
var never = words(`node_modules bower_components vendor venv env virtualenv site-packages __pycache__
	dist build out output target obj bin _build deps Pods Carthage DerivedData coverage tmp log logs`)

// aside are directories, or words in the names of some, that hold something
// beside the project: a file of Rust in a fixture is no reason for Rust.
var aside = words(`test tests testing testdata testfiles testsuite spec specs fixture fixtures mock mocks e2e
	example examples sample samples demo demos doc docs documentation website tutorial tutorials
	template templates skeleton skeletons scaffold scaffolds boilerplate snippets
	bench benches benchmark benchmarks playground playgrounds fuzz
	third party thirdparty external externals extern contrib legacy archive archived`)

// openHidden are the hidden directories that are looked into all the same.
var openHidden = words(`.devcontainer .github workflows .mvn .config .cargo`)

func words(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// read reads the project below fsys: breadth first, so that what is nearest to
// the root is there when it gets too much. With all, it looks aside too.
func read(fsys fs.FS, all bool) *project { return readAs(fsys, all, kind, most) }

// most is how much is read of a file of a kind.
func most(k string) int {
	switch {
	case locks[k]:
		return maxLock
	case atTop[k]:
		return 4 << 10
	case silent[k]:
		return 0
	}
	return maxFile
}

// readAs is read for the files that kind names, of each as much as most says.
func readAs(fsys fs.FS, all bool, kind func(dir, name string) string, most func(kind string) int) *project {
	p := &project{code: map[string]int{}, top: map[string]bool{}, paths: map[string]int{}}
	dirs, entries, size := []string{"."}, 0, 0
	for n := 0; n < len(dirs) && n < maxDirs && entries < maxEntries; n++ {
		dir := dirs[n]
		depth := 0
		if dir != "." {
			depth = strings.Count(dir, "/") + 1
		}
		in, _ := fs.ReadDir(fsys, dir) // one that can't be read tells nothing
		entries += len(in)
		for _, e := range in {
			at := path.Join(dir, e.Name())
			if e.IsDir() && depth < maxDepth && looked(at, all) {
				dirs = append(dirs, at)
			}
			if !e.Type().IsRegular() {
				continue
			}
			p.count(e.Name(), depth)
			k := kind(dir, e.Name())
			if k == "" || len(p.files) >= maxFiles || size >= maxText {
				continue
			}
			text := head(fsys, at, most(k))
			size += len(text)
			p.paths[at] = len(p.files)
			p.files = append(p.files, file{dir: dir, name: e.Name(), kind: k, depth: depth, text: text})
		}
	}
	return p
}

// looked reports whether a directory is one to look into.
func looked(at string, all bool) bool {
	name := path.Base(at)
	if strings.HasPrefix(name, ".") || strings.HasPrefix(at, ".github/") {
		return openHidden[name]
	}
	if never[name] {
		return false
	}
	return all || !slices.ContainsFunc(wordRE.FindAllString(name, -1), func(w string) bool { return aside[strings.ToLower(w)] })
}

// wordRE takes a name apart: eShop.UnitTests, starter-templates, test_apps.
var wordRE = regexp.MustCompile(`[A-Z]?[a-z0-9]+|[A-Z]+`)

// head is the text of a file, most bytes at most.
func head(fsys fs.FS, name string, most int) string {
	if most == 0 {
		return ""
	}
	f, err := fsys.Open(name)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, int64(most)))
	return string(b)
}

// codeExt are the extensions of source files that tell of a language.
var codeExt = words(`.go .rs .java .kt .cs .php .rb .ex .exs .py`)

func (p *project) count(name string, depth int) {
	ext := path.Ext(name)
	if !codeExt[ext] {
		return
	}
	p.code[ext]++
	if depth == 0 {
		p.top[ext] = true
	}
}

// telling are the files, by their names, that tell of a tool. Others do by a
// part of their names (kind).
var telling = words(`.tool-versions mise.toml .mise.toml Aptfile apt.txt
	go.mod go.work .go-version
	Cargo.toml Cargo.lock rust-toolchain rust-toolchain.toml
	pom.xml build.gradle build.gradle.kts gradle.properties libs.versions.toml gradle-wrapper.properties
	gradle-daemon-jvm.properties maven-wrapper.properties mvnw gradlew .java-version .sdkmanrc system.properties
	global.json Directory.Build.props Directory.Packages.props
	composer.json composer.lock .php-version
	Gemfile Gemfile.lock gems.rb gems.locked .ruby-version
	mix.exs mix.lock
	pyproject.toml setup.py setup.cfg Pipfile Pipfile.lock poetry.lock uv.lock pdm.lock .python-version runtime.txt
	package.json package-lock.json npm-shrinkwrap.json pnpm-lock.yaml pnpm-workspace.yaml yarn.lock .yarnrc.yml
	bun.lock bun.lockb .nvmrc .node-version
	CMakeLists.txt meson.build configure.ac configure.in Makefile
	cpanfile Makefile.PL Build.PL stack.yaml cabal.project dune-project renv.lock project.clj
	pubspec.yaml Project.toml rebar.config deno.json deno.jsonc Package.swift build.sbt build.zig gleam.toml shard.yml
	devcontainer.json structure.sql`)

// locks are the files that a tool lists every package in. atTop are those of
// them that say in their first lines what is asked, and silent the files that
// tell by being there.
var locks = words(`Cargo.lock composer.lock Gemfile.lock gems.locked poetry.lock uv.lock pdm.lock Pipfile.lock requirements.txt`)
var atTop = words(`pnpm-lock.yaml yarn.lock`)
var silent = words(`package-lock.json npm-shrinkwrap.json bun.lock bun.lockb mvnw gradlew structure.sql renv.lock`)

// readmeRE are the files that tell a newcomer what to install.
var readmeRE = regexp.MustCompile(`(?i)^(?:readme|contributing|install|installation|installing|building|development|developing|hacking)(?:\.(?:md|mdx|rst|txt|adoc))?$`)

// kind is what a file is read for: its name, or the pattern it is one of; ""
// if it tells nothing.
func kind(dir, name string) string {
	switch ext := path.Ext(name); {
	case strings.HasPrefix(dir, ".github"):
		if ext == ".yml" || ext == ".yaml" {
			return "workflow"
		}
	case path.Base(dir) == ".cargo":
		if name == "config.toml" || name == "config" {
			return "cargo config"
		}
	case telling[name]:
		return name
	case ext == ".csproj" || ext == ".fsproj" || ext == ".vbproj":
		return "*.csproj"
	case ext == ".gemspec", ext == ".cmake", ext == ".cabal":
		return "*" + ext
	case ext == ".txt" && strings.HasPrefix(name, "requirements"),
		(ext == ".txt" || ext == ".in") && path.Base(dir) == "requirements":
		return "requirements.txt"
	case name == "Dockerfile" || name == "Containerfile" || ext == ".Dockerfile" || ext == ".dockerfile" ||
		strings.HasPrefix(name, "Dockerfile.") || strings.HasPrefix(name, "Dockerfile-"):
		return "Dockerfile"
	case strings.HasSuffix(name, "-schema.sql") && path.Base(dir) == "schema": // Laravel's
		return "structure.sql"
	case readmeRE.MatchString(name):
		return "README"
	}
	return ""
}

// all are the files of these kinds, the nearest to the root first.
func (p *project) all(kinds ...string) []file {
	var fs []file
	for _, f := range p.files {
		if slices.Contains(kinds, f.kind) {
			fs = append(fs, f)
		}
	}
	return fs
}

// told reports whether some file tells of the project's own language or tools.
// A project of examples has a README and workflows too.
func (p *project) told() bool {
	return slices.ContainsFunc(p.files, func(f file) bool { return f.kind != "README" && f.kind != "workflow" })
}

// has reports whether there is a file of one of these kinds.
func (p *project) has(kinds ...string) bool {
	return slices.ContainsFunc(p.files, func(f file) bool { return slices.Contains(kinds, f.kind) })
}

// at is the text of a file in a directory, and whether it is there.
func (p *project) at(dir, name string) (string, bool) {
	if i, ok := p.paths[path.Join(dir, name)]; ok {
		return p.files[i].text, true
	}
	return "", false
}

// above is the text of a file in a directory or the nearest one above it.
func (p *project) above(dir, name string) (string, bool) {
	for {
		if text, ok := p.at(dir, name); ok || dir == "." {
			return text, ok
		}
		dir = path.Dir(dir)
	}
}
