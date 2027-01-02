package tools

import (
	"io/fs"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
)

// Host is a host that a project's package files take packages from: an index
// in a lock file, a repository in a build file. The launcher offers it to the
// user and opens nothing by itself (launch, setup.go).
//
// The agent can write every one of these files, and so can whoever wrote a
// project that was cloned. So a host is taken only from a place whose meaning
// is fixed, and nothing of the file but the name gets out: What is one of this
// program's own phrases.
type Host struct {
	Name string // in lower case, without a port
	File string // the first file that names it, from the project's root
	What string // what it is there: "a package index"
}

// maxHosts is how many are found at most. A file made to name thousands is no
// use: the user is shown a dozen.
const maxHosts = 64

// hostFiles are the files that name hosts, and what a host is in each.
var hostFiles = map[string]func(text string, add func(what, address string)){
	"uv.lock":             uvLock,
	"pyproject.toml":      uvIndexes,
	"yarn.lock":           yarnLock,
	"pom.xml":             pomRepositories,
	"build.gradle":        gradleRepositories,
	"build.gradle.kts":    gradleRepositories,
	"settings.gradle":     gradleRepositories,
	"settings.gradle.kts": gradleRepositories,
	"libman.json":         libmanProvider,
}

// Hosts returns the hosts that the package files of the project in dir name,
// those of the files nearest to the root first. It reads as much as Find does
// and no more.
func Hosts(dir string) ([]Host, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return hosts(r.FS()), nil
}

func hosts(fsys fs.FS) []Host {
	kind := func(_, name string) string {
		if hostFiles[name] == nil {
			return ""
		}
		return name
	}
	p := readAs(fsys, false, kind, func(k string) int {
		if strings.HasSuffix(k, ".lock") {
			return maxLock
		}
		return maxFile
	})
	var out []Host
	seen := map[string]bool{}
	for _, f := range p.files {
		hostFiles[f.kind](f.text, func(what, address string) {
			name := hostOf(address)
			if name == "" || seen[name] || len(out) >= maxHosts {
				return
			}
			seen[name] = true
			out = append(out, Host{Name: name, File: path.Join(f.dir, f.name), What: what})
		})
	}
	return out
}

// hostNameRE is a host's name on the public internet: it has a dot, and none of
// the ways to write an address is one.
var hostNameRE = regexp.MustCompile(`^([a-z0-9-]+\.)+[a-z][a-z0-9-]*$`)

// hostOf is the host of an address that packages come from over HTTPS, "" for
// any other: one with a login, another port, a variable in it.
func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" && u.Port() != "443" {
		return ""
	}
	name := strings.ToLower(u.Hostname())
	if !HostName(name) {
		return ""
	}
	return name
}

// HostName reports whether name is a host's whole name on the public internet
// and nothing else: no pattern, no port, no address.
func HostName(name string) bool { return len(name) <= 253 && hostNameRE.MatchString(name) }

var (
	uvRegistryRE = regexp.MustCompile(`\bregistry = "(https://[^"\s]+)"`)
	uvFileRE     = regexp.MustCompile(`\burl = "(https://[^"\s]+)"`)
	yarnRE       = regexp.MustCompile(`(?m)^[ \t]+resolved "(https://[^"\s]+)"`)
	xmlCommentRE = regexp.MustCompile(`(?s)<!--.*?-->`)
	pomRepoRE    = regexp.MustCompile(`(?s)<(repository|pluginRepository)>(.*?)</(?:repository|pluginRepository)>`)
	pomURLRE     = regexp.MustCompile(`<url>\s*(https://[^<\s]+)\s*</url>`)
	// A comment of Gradle's: to the line's end, where no address stands
	// before it ("https://").
	gradleCommentRE = regexp.MustCompile(`(?m)(?:^|[ \t])//.*$|(?s:/\*.*?\*/)`)
	// maven { url = "…" }, maven { url "…" }, maven { url = uri("…") },
	// maven("…"), maven(url = "…").
	gradleRepoRE = regexp.MustCompile(`\bmaven\s*(?:\{[^{}]*?\burl\s*=?\s*(?:uri\s*\(\s*)?|\(\s*(?:url\s*=\s*)?(?:uri\s*\(\s*)?)["'](https://[^"'\s]+)["']`)
	libmanRE     = regexp.MustCompile(`"(?:defaultProvider|provider)"\s*:\s*"cdnjs"`)
)

// uvLock: every package says which index it is from, and each of its files
// where it lies.
func uvLock(text string, add func(what, address string)) {
	for _, m := range uvRegistryRE.FindAllStringSubmatch(text, -1) {
		add("a package index", m[1])
	}
	for _, m := range uvFileRE.FindAllStringSubmatch(text, -1) {
		add("where an index keeps its packages", m[1])
	}
}

// uvIndexes: the indexes that pyproject.toml gives uv, [[tool.uv.index]].
func uvIndexes(text string, add func(what, address string)) {
	for _, e := range toml(text) {
		if e.table == "tool.uv.index" && e.key == "url" {
			add("a package index", firstString(e.value))
		}
	}
}

// yarnLock: where each package was got from (Yarn 1).
func yarnLock(text string, add func(what, address string)) {
	for _, m := range yarnRE.FindAllStringSubmatch(text, -1) {
		add("a package registry", m[1])
	}
}

func pomRepositories(text string, add func(what, address string)) {
	for _, r := range pomRepoRE.FindAllStringSubmatch(xmlCommentRE.ReplaceAllString(text, ""), -1) {
		for _, m := range pomURLRE.FindAllStringSubmatch(r[2], -1) {
			add("a Maven repository", m[1])
		}
	}
}

func gradleRepositories(text string, add func(what, address string)) {
	for _, m := range gradleRepoRE.FindAllStringSubmatch(gradleCommentRE.ReplaceAllString(text, ""), -1) {
		add("a Maven repository", m[1])
	}
}

// libmanProvider: the library manager of .NET names where its files come from
// by a word. Of its providers only cdnjs has a host that isn't open already.
func libmanProvider(text string, add func(what, address string)) {
	if libmanRE.MatchString(text) {
		add("the provider cdnjs", "https://cdnjs.cloudflare.com")
	}
}
