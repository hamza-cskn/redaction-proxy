package tools

import (
	"regexp"
	"slices"
)

var (
	rubyLineRE  = regexp.MustCompile(`(?m)^\s*ruby[\s(]+((?:["'][^"']*["'][,\s]*)+)`)
	rubyLockRE  = regexp.MustCompile(`(?m)^RUBY VERSION\s+ruby (\d+\.\d+\.\d+)`)
	rubyGemRE   = regexp.MustCompile(`required_ruby_version\s*=\s*(.*)`)
	rubyImageRE = regexp.MustCompile(`^ruby:(?:dev-)?(?:\d+-)?(\d+\.\d+(?:\.\d+)?)`)
)

// Ruby's images are compiled for one Debian, and the oldest for this one is 3.1.
var (
	rubyKnown   = []version{ver(3, 4), ver(3, 3), ver(3, 2), ver(3, 1), ver(4, 0)}
	rubyDefault = rubyKnown[0]
)

// ruby is the exact version that the project pins: Bundler refuses any other
// than the one the Gemfile names.
func ruby(p *project) []Need {
	if !p.has("Gemfile", "gems.rb", "*.gemspec", ".ruby-version") && !p.codeAlone(".rb") && len(p.pinned("ruby")) == 0 {
		return nil
	}
	named := append(p.versionFiles(".ruby-version"), p.pinned("ruby")...)
	var allowed []limits
	for _, f := range p.all("Gemfile", "gems.rb", "Gemfile.lock", "gems.locked", "*.gemspec") {
		switch f.kind {
		case "Gemfile", "gems.rb":
			if m := rubyLineRE.FindStringSubmatch(f.text); m != nil {
				allowed = append(allowed, parseLimits(m[1], plain))
			}
		case "*.gemspec":
			if m := rubyGemRE.FindStringSubmatch(f.text); m != nil {
				allowed = append(allowed, parseLimits(m[1], plain))
			}
		default:
			if m := rubyLockRE.FindStringSubmatch(f.text); m != nil {
				named = appendPin(named, m[1], f.depth)
			}
		}
	}
	for _, ls := range allowed {
		for _, v := range ls.exact() {
			named = append(named, pin{v: v})
		}
	}
	named = append(named, p.inBase(rubyImageRE)...)
	fits := func(v version) bool {
		for _, ls := range allowed {
			if !ls.allow(v.newest()) && !ls.allow(v) {
				return false
			}
		}
		return true
	}
	var want version
	if i := slices.IndexFunc(named, func(at pin) bool { return at.v.named > 1 && fits(at.v) }); i >= 0 {
		want = named[i].v
	} else if i := slices.IndexFunc(rubyKnown, fits); i >= 0 {
		want = rubyKnown[i]
	} else {
		want = rubyDefault
	}
	n := Need{MB: 90, of: "ruby"}
	for _, v := range rubyTries(want) {
		image := "ruby:" + v.String() + "-slim-bookworm"
		// Where gem itself puts what a user installs who may not write to
		// Ruby's own directory. Extensions in there fit one line of Ruby.
		gems := home + "/.gem/ruby/" + v.short(2).String() + ".0"
		n.try("Ruby "+v.String(),
			"COPY --from="+image+" /usr/local /usr/local",
			"ENV LANG=C.UTF-8 GEM_HOME="+gems+" PATH=$PATH:"+gems+"/bin",
			"RUN "+apt("libyaml-dev", "libffi-dev", "libgmp-dev", "libssl-dev", "zlib1g-dev")+" && ldconfig && ruby --version && bundle --version")
	}
	return []Need{n}
}

// rubyTries are the exact version, the latest of its line, and the nearest one
// there is an image of.
func rubyTries(want version) []version {
	vs := []version{want}
	if line := want.short(2); line != want {
		vs = append(vs, line)
	}
	if !slices.Contains(rubyKnown, want.short(2)) {
		near := rubyDefault
		if want.compare(ver(3, 1)) < 0 {
			near = ver(3, 1)
		}
		vs = append(vs, near)
	}
	return vs
}
