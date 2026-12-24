package tools

import (
	"regexp"
	"strings"
)

// base is an image that a Dockerfile of the project builds on.
type base struct {
	name, tag string // "python", "3.12-slim"
	depth     int
}

var (
	argRE  = regexp.MustCompile(`(?im)^\s*ARG\s+(\w+)=["']?([^"'\s]*)`)
	fromRE = regexp.MustCompile(`(?im)^\s*FROM\s+(?:--platform=\S+\s+)?["']?([^"'\s]+)`)
	// imageRE is the image that a dev container names, without a Dockerfile.
	imageRE = regexp.MustCompile(`"image"\s*:\s*"([^"]+)"`)
	varRE   = regexp.MustCompile(`\$\{?(\w+)(?::?-([^}]*))?\}?`)
)

// bases are the images of the project's own Dockerfiles and dev container: the
// ones it runs on tell its languages' versions, where nothing else does.
func (p *project) bases() []base {
	var bs []base
	for _, f := range p.all("Dockerfile", "devcontainer.json") {
		args := map[string]string{}
		for _, m := range argRE.FindAllStringSubmatch(f.text, -1) {
			if _, ok := args[m[1]]; !ok {
				args[m[1]] = m[2]
			}
		}
		re := fromRE
		if f.kind == "devcontainer.json" {
			re = imageRE
		}
		for _, m := range re.FindAllStringSubmatch(f.text, -1) {
			image := m[1]
			for range 3 { // an argument can name another
				image = varRE.ReplaceAllStringFunc(image, func(s string) string {
					v := varRE.FindStringSubmatch(s)
					if a := args[v[1]]; a != "" {
						return a
					}
					return v[2]
				})
			}
			image, _, _ = strings.Cut(image, "@")
			at := strings.LastIndexByte(image, '/') + 1
			name, tag, _ := strings.Cut(image[at:], ":")
			bs = append(bs, base{name: name, tag: tag, depth: f.depth})
		}
	}
	return bs
}

// inBase are the versions of a language in the project's Dockerfiles. Each
// expression takes it out of "image:tag" by its group.
func (p *project) inBase(res ...*regexp.Regexp) []pin {
	var pins []pin
	for _, b := range p.bases() {
		for _, re := range res {
			if m := re.FindStringSubmatch(b.name + ":" + b.tag); m != nil {
				pins = appendPin(pins, m[1], b.depth)
				break
			}
		}
	}
	return byDepth(pins)
}

var (
	installRE = regexp.MustCompile(`(?:apt-get|apt|aptitude|apk)\s+(?:[^\n;&|]*\s)?(?:install|add)\s+([^\n;&|]*)`)
	valueRE   = regexp.MustCompile(`(?m)^\s*(?:ARG|ENV)\s+(\w+)[=\s]\s*(.*)$`)
	remarkRE  = regexp.MustCompile(`(?m)^\s*#.*\n`)
)

// commands are a Dockerfile's lines without its remarks, each on one line.
func commands(text string) string {
	text = remarkRE.ReplaceAllString(strings.ReplaceAll(text, "\r", ""), "")
	return strings.ReplaceAll(text, "\\\n", " ")
}

// installed are the words behind "apt-get install" in the project's own
// Dockerfiles, workflows and READMEs, and the lines of Heroku's Aptfile.
func (p *project) installed() map[string]bool {
	names := map[string]bool{}
	take := func(s string) {
		for w := range strings.FieldsSeq(s) {
			names[strings.Trim(w, "\"'`.,)")] = true
		}
	}
	for _, f := range p.all("Dockerfile", "workflow", "README", "Aptfile", "apt.txt") {
		text := commands(f.text)
		if f.kind == "Aptfile" || f.kind == "apt.txt" {
			take(text)
			continue
		}
		values := map[string]string{}
		for _, m := range valueRE.FindAllStringSubmatch(text, -1) {
			values[m[1]] = m[2]
		}
		for _, m := range installRE.FindAllStringSubmatch(text, -1) {
			take(m[1])
			for _, v := range varRE.FindAllStringSubmatch(m[1], -1) {
				take(values[v[1]])
			}
		}
	}
	return names
}
