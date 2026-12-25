package fsproj

import (
	"path"
	"regexp"
	"strings"

	"redactproxy/internal/anycase"
	"redactproxy/internal/detect"
	"redactproxy/internal/scrub"
)

// profile: secret files are scanned with the stricter rules.
func (p *Projector) profile(real string) detect.Profile {
	if _, list := p.lists[anycase.Fold(real)]; list {
		return detect.ProfileSecretHeavy
	}
	return p.nextProfile(real)
}

// Secret reports whether a file of this name is read by the stricter rules. A
// list of users is known by its name alone: git shows it as it was in another
// directory, or from there.
func (p *Projector) Secret(file string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for list := range p.lists {
		if path.Base(list) == anycase.Fold(path.Base(file)) {
			return true
		}
	}
	return p.profile(file) == detect.ProfileSecretHeavy
}

// nextProfile is the profile of real in the next run, by the settings as they
// are now.
func (p *Projector) nextProfile(real string) detect.Profile {
	if scrub.SecretFile(real) || p.lists[anycase.Fold(real)] {
		return detect.ProfileSecretHeavy
	}
	return detect.ProfileDefault
}

// authFileRE is the setting that names PgBouncer's list of users.
var authFileRE = regexp.MustCompile(`(?m)^[ \t]*auth_file[ \t]*=[ \t]*(\S+)`)

// findLists marks the files that a pgbouncer.ini in set names as its list of
// users: secret files, whatever they are called. The path is one where
// PgBouncer runs, so the file is looked for from the settings' directory,
// and by its name beside them. A file once named stays one, as the sandbox
// can edit the settings. The next run doesn't know that, so what it would show
// of the file stays hidden there (keepHidden). findLists reports whether a
// list is new.
func (p *Projector) findLists(set map[string]fileInfo) (found bool, err error) {
	if p.lists == nil {
		p.lists = map[string]bool{}
	}
	now := map[string]bool{}
	for f := range set {
		dir, base := path.Split(anycase.Fold(f))
		if !strings.HasPrefix(base, "pgbouncer") || !strings.HasSuffix(base, ".ini") {
			continue
		}
		b, err := p.real.ReadFile(f)
		if err != nil {
			continue
		}
		for _, m := range authFileRE.FindAllStringSubmatch(string(b), -1) {
			for _, name := range []string{m[1], path.Base(m[1])} {
				name = path.Join(dir, anycase.Fold(name))
				if _, list := p.lists[name]; !list {
					found = true
				}
				p.lists[name], now[name] = true, true
			}
		}
	}
	for f, named := range p.lists {
		if !named || now[f] {
			continue
		}
		p.lists[f] = false
		for _, e := range p.byReal {
			if anycase.Fold(e.real) != f {
				continue
			}
			if err := alone(func() error { return p.keepHidden(e.real, e) }); unsearched(err) {
				p.hide(e, err) // project does it when the sandbox can have the file again
			} else if err != nil {
				return found, err
			}
		}
	}
	return found, nil
}
