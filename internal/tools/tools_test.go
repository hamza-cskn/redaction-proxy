package tools

import (
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// tree are a project's files, path by path. What stands in the tables is out
// of the files of the project that is named, as much of them as tells.
type tree map[string]string

type found struct {
	name  string
	files tree
	want  string // brief
}

func check(t *testing.T, cases []found) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := brief(find(c.files.fs())); got != c.want {
				t.Errorf("got  %s\nwant %s", got, c.want)
			}
		})
	}
}

func (files tree) fs() fs.FS {
	m := fstest.MapFS{}
	for name, text := range files {
		m[name] = &fstest.MapFile{Data: []byte(text)}
	}
	return m
}

var (
	fromRefRE = regexp.MustCompile(`--from=(\S+)`)
	packageRE = regexp.MustCompile(`(?:npm install -g --force|--disable-pip-version-check) (\S+)`)
	aptRE     = regexp.MustCompile(`install -y --no-install-recommends (.*?) &&`)
)

// brief is what the needs come from: the ways to bring one with | between
// them, the best first, and the needs with ; between them.
func brief(ns []Need) string {
	var all []string
	for _, n := range ns {
		var ways []string
		for _, try := range n.Tries {
			ways = append(ways, from(try))
		}
		all = append(all, strings.Join(slices.Compact(ways), " | "))
	}
	return strings.Join(all, "; ")
}

func from(try Try) string {
	text := strings.Join(try.Lines, "\n")
	if strings.Contains(text, "; do if apt-get install -s ") {
		return "what there is of them"
	}
	for _, re := range []*regexp.Regexp{fromRefRE, packageRE, aptRE} {
		var got []string
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			if !slices.Contains(got, m[1]) {
				got = append(got, m[1])
			}
		}
		if s := strings.Join(got, " "); s == strings.Join(usual, " ") {
			return "the usual libraries"
		} else if s != "" {
			return s
		}
	}
	return "no " + try.Name
}

// What a way leaves out it says by the names that stand in its own lines.
func TestLeft(t *testing.T) {
	try := Try{Lines: []string{"RUN " + aptEach("libpq-dev", "tclx8.4", "xorg-dev")}}
	said := "#6 [2/2] RUN apt-get update\n#6 2.10 no tclx8.4\n#6 2.31 no tclx8.4\n#6 2.35 no xorg-dev\n#6 9.1 no license\n#6 9.2 checking for foo... no\n"
	if got := strings.Join(try.Left(said), " "); got != "tclx8.4 xorg-dev" {
		t.Errorf("got %q", got)
	}
}

// A project of a language that the base has needs nothing.
func TestNothingNeeded(t *testing.T) {
	check(t, []found{
		{"nestjs/typescript-starter", tree{"package.json": `{"name": "nest-typescript-starter", "dependencies": {"@nestjs/core": "^11.1.9"}}`, "package-lock.json": `{}`, "src/main.ts": ""}, ""},
		{"psf/requests", tree{"pyproject.toml": "[project]\nname = \"requests\"\nrequires-python = \">=3.10\"\n", "setup.py": "from setuptools import setup\nsetup()\n"}, ""},
		{"empty", tree{}, ""},
		{"text", tree{"notes.txt": "go 1.26"}, ""},
	})
}

// What lies beside a project is no reason for a language: its tests' data, its
// documentation, what a package manager put there.
func TestBesideTheProject(t *testing.T) {
	check(t, []found{
		{"sharkdp/bat, the syntax tests", tree{
			"Cargo.toml":                                   "[package]\nname = \"bat\"\nrust-version = \"1.88\"\n",
			"tests/syntax-tests/source/Go/go.mod":          "module x\n\ngo 1.14\n",
			"tests/syntax-tests/source/Ruby/Gemfile":       "source 'https://rubygems.org'\n",
			"tests/syntax-tests/source/Java/pom.xml":       "<project></project>",
			"tests/syntax-tests/source/Elixir/mix.exs":     "",
			"tests/syntax-tests/source/PHP/composer.json":  "{}",
			"tests/syntax-tests/source/CSharp/bat.csproj":  "<Project/>",
			"tests/syntax-tests/source/dotnet/global.json": `{"sdk": {"version": "9.0.100"}}`,
		}, "rust:1-slim-bookworm"},
		{"rubygems/gemstash, a gem as data", tree{
			"package.json": `{}`, "spec/data/gems/example/example.gemspec": "", "docs/Gemfile": "", "website/Gemfile": "",
		}, ""},
		{"installed packages", tree{
			"package.json": `{}`, "node_modules/bcrypt/binding/go.mod": "go 1.20\n", "vendor/x/Cargo.toml": "", "dist/pom.xml": "", ".venv/lib/x/go.mod": "",
		}, ""},
		{"a project's own test projects", tree{
			"package.json": `{}`, "Shop.UnitTests/Shop.UnitTests.csproj": "", "starter-templates/go.mod": "go 1.26\n", "third_party/zlib/CMakeLists.txt": "",
		}, ""},
		// stripe-samples: nothing but such directories.
		{"a project of examples", tree{"README.md": "", "samples/server/go.mod": "module x\n\ngo 1.26\n"}, "golang:1.26-alpine | golang:1.27-alpine"},
		{"a monorepo", tree{"package.json": `{}`, "apps/api/go.mod": "module api\n\ngo 1.27\n"}, "golang:1.27-alpine"},
		{"too deep", tree{"package.json": `{}`, "a/b/c/d/e/go.mod": "module x\n\ngo 1.27\n"}, ""},
	})
}

// Every kind of file with text in the place of every version: nothing of it
// gets into a line, and no line becomes two.
func TestHostileFiles(t *testing.T) {
	// It looks like a version, a name or an end of what stands before it.
	const mark = "EVIL"
	texts := []string{
		"1.26\nRUN " + mark, "3.12 && " + mark, "$(" + mark + ")", "`" + mark + "`", "22.1.0-" + mark, "21-" + mark, "\"; " + mark + " #",
		"99999999999999999999.1", "3.१२", "1.27\\\nRUN " + mark, "3.12\r\nRUN " + mark, "3.4.5\x00" + mark, "1.2.3.4.5" + mark, "latest", "lts/" + mark, "-1", "1e9", "0x10",
	}
	forms := map[string][]string{ // %s is the text
		"go.mod":              {"module x\n\ngo %s\n", "module x\ntoolchain go%s\n", "require %s v1.2.3\n"},
		".go-version":         {"%s"},
		"rust-toolchain.toml": {"[toolchain]\nchannel = \"%s\"\ncomponents = [\"%[1]s\"]\ntargets = [\"%[1]s\"]\n"},
		"rust-toolchain":      {"%s", "nightly-%s"},
		"Cargo.toml":          {"[package]\nrust-version = \"%s\"\n"},
		"Cargo.lock":          {"[[package]]\nname = \"%s\"\n"},
		".cargo/config.toml":  {"[build]\nlinker = \"%s\"\n"},
		"pom.xml":             {"<project><properties><java.version>%s</java.version></properties></project>"},
		"build.gradle":        {"java { toolchain { languageVersion = JavaLanguageVersion.of(%s) } }"},
		"gradle/wrapper/gradle-wrapper.properties": {"distributionUrl=https\\://services.gradle.org/distributions/gradle-%s-bin.zip"},
		".java-version":                   {"%s"},
		".sdkmanrc":                       {"java=%s"},
		"global.json":                     {`{"sdk": {"version": "%s", "rollForward": "%[1]s"}}`},
		"a.csproj":                        {"<Project><PropertyGroup><TargetFramework>net%s</TargetFramework></PropertyGroup><PackageReference Include=\"%[1]s\"/></Project>"},
		"composer.json":                   {`{"require": {"php": "%s", "ext-%[1]s": "*"}}`},
		".php-version":                    {"%s"},
		".ruby-version":                   {"%s"},
		"Gemfile":                         {"ruby '%s'\ngem '%[1]s'\n"},
		"Gemfile.lock":                    {"RUBY VERSION\n   ruby %s\n"},
		"x.gemspec":                       {"s.required_ruby_version = '%s'"},
		"mix.exs":                         {`      elixir: "%s",`},
		"pyproject.toml":                  {"[project]\nrequires-python = \"%s\"\ndependencies = [\"%[1]s\"]\n[tool.uv]\nrequired-version = \"%[1]s\"\n", "[tool.poetry.dependencies]\npython = \"%s\"\n"},
		"poetry.lock":                     {"# This file is automatically @generated by Poetry %s and\n[[package]]\nname = \"%[1]s\"\n"},
		"Pipfile":                         {"[requires]\npython_version = \"%s\"\n"},
		"requirements.txt":                {"# This file is autogenerated by pip-compile with Python %s\n%[1]s==1.0\n"},
		".python-version":                 {"%s"},
		"runtime.txt":                     {"python-%s"},
		"package.json":                    {`{"packageManager": "pnpm@%s", "engines": {"node": "%[1]s", "pnpm": "%[1]s"}, "volta": {"node": "%[1]s"}, "dependencies": {"%[1]s": "1"}}`},
		"pnpm-lock.yaml":                  {"lockfileVersion: '%s'\n"},
		".nvmrc":                          {"%s"},
		".node-version":                   {"%s"},
		".tool-versions":                  {"nodejs %s\npython %[1]s\ngolang %[1]s\nruby %[1]s\nelixir %[1]s\nrust %[1]s\njava %[1]s\nphp %[1]s\ndotnet %[1]s\n"},
		"mise.toml":                       {"[tools]\nnode = \"%s\"\npython = [\"%[1]s\"]\n\"%[1]s\" = \"1\"\n"},
		"Dockerfile":                      {"ARG V=%s\nFROM python:${V}\nFROM golang:%[1]s\nFROM ruby:%[1]s\nFROM node:%[1]s\nRUN apt-get install -y %[1]s libpq-dev\n"},
		".devcontainer/devcontainer.json": {`{"image": "mcr.microsoft.com/devcontainers/python:%s"}`},
		".github/workflows/ci.yml":        {"      - run: sudo apt-get install -y %s\n          extensions: %[1]s\n"},
		"README.md":                       {"sudo apt install %s\n"},
		"Aptfile":                         {"%s\n"},
		"CMakeLists.txt":                  {"set(CMAKE_CXX_STANDARD %s)\nfind_package(%[1]s)\n"},
		"Makefile":                        {"db:\n\t%s\n"},
	}
	// The languages' own files, so that each version of a pin counts.
	with := tree{"go.mod": "module x\n", "Cargo.toml": "", "pom.xml": "<project/>", "a.csproj": "", "composer.json": "{}", "Gemfile": "", "mix.exs": "", "package.json": "{}"}
	for name, texts2 := range forms {
		for _, form := range texts2 {
			for _, text := range texts {
				files := tree{}
				for n, s := range with {
					files[n] = s
				}
				files[name] = fmt.Sprintf(form, text)
				for _, n := range find(files.fs()) {
					for _, try := range n.Tries {
						for _, line := range append(slices.Clone(try.Lines), try.Name) {
							if strings.Contains(line, mark) || strings.ContainsAny(line, "\n\r\x00\\१२") {
								t.Errorf("%s with %q: %q", name, text, line)
							}
						}
					}
				}
			}
		}
	}
}

// FuzzLines puts any text into any of the files: the lines are made of the
// program's own words and of numbers.
func FuzzLines(f *testing.F) {
	copyRE := regexp.MustCompile(`^COPY --from=[a-z./-]+:[a-z0-9.-]+ /[a-z0-9./-]+ /[a-z0-9./-]+$`)
	f.Add("go.mod", "module x\n\ngo 1.27.1\n")
	f.Add(".nvmrc", "v16.18.0")
	f.Add("package.json", `{"engines": {"node": ">=26"}}`)
	f.Add(".python-version", "3.13\n")
	f.Fuzz(func(t *testing.T, name, text string) {
		if !fs.ValidPath(name) || name == "." || kind(".", name) == "" {
			t.Skip()
		}
		for _, n := range find(tree{name: text}.fs()) {
			for _, try := range n.Tries {
				for _, line := range try.Lines {
					if strings.ContainsAny(line, "\n\r\x00") || strings.HasPrefix(line, "COPY") && !copyRE.MatchString(line) {
						t.Errorf("%q", line)
					}
				}
			}
		}
	})
}

// endless is a directory tree without an end.
type endless struct{ read int }

func (e *endless) Open(string) (fs.File, error) { return nil, fs.ErrNotExist }

func (e *endless) ReadDir(name string) ([]fs.DirEntry, error) {
	e.read++
	m := fstest.MapFS{}
	for i := range 40 {
		m[fmt.Sprintf("d%d/go.mod", i)] = &fstest.MapFile{}
		m[fmt.Sprintf("go%d.go", i)] = &fstest.MapFile{}
	}
	return m.ReadDir(".")
}

func TestLimits(t *testing.T) {
	e := &endless{}
	read(e, true)
	if e.read > maxDirs {
		t.Errorf("read %d directories", e.read)
	}
	// Files that are made to take long: the longest there may be of the kinds
	// that are looked at the closest.
	for name, line := range map[string]string{
		"uv.lock":          "a = [\n1,\n1,\n",
		"pyproject.toml":   "a = [\n1,\n1,\n",
		"mise.toml":        "[tools]\nx = { a = [\n",
		"requirements.txt": "psycopg2 ",
		"Dockerfile":       "RUN apt-get install \\\n a \\\n$A ",
		"build.gradle":     "JavaLanguageVersion.of(jvmToolchain(",
		"composer.lock":    `{"packages":[`,
		"Gemfile":          "ruby '1', ",
	} {
		begun := time.Now()
		find(tree{name: strings.Repeat(line, maxLock/len(line))}.fs())
		if took := time.Since(begun); took > 20*time.Second {
			t.Errorf("%s took %s", name, took)
		}
	}
}

// The order of the layers is that of their sizes, and the same for every
// project: what two of them have in common they share.
func TestOrder(t *testing.T) {
	check(t, []found{{"all", tree{
		"go.mod": "module x\n\ngo 1.27\n", "pom.xml": "<project/>", "Cargo.toml": "", "package.json": `{"packageManager": "bun@1.4.5"}`,
		"requirements.txt": "psycopg2==2.9.13\nweasyprint\n", ".python-version": "3.13", "Pipfile": "",
	}, "golang:1.27-alpine; maven:3-eclipse-temurin-21; rust:1-slim-bookworm; python:3.13-slim-bookworm; the usual libraries | what there is of them; " +
		"libharfbuzz-subset0 libpango-1.0-0 libpangoft2-1.0-0 | what there is of them; pipenv==2026.14.5; bun@1.4.5"}})
}
