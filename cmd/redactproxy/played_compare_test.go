package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/testkit"
)

// What the sandbox has is compared with what the user has: a secret never shows, and
// every other byte is as it was.

// stands is what may stand for a secret: a marker, or a value that a program reads as
// what the real one is (internal/standin). A key's is as long as the key: standsFor.
var stands = regexp.MustCompile(`^(?:` + strings.Join([]string{
	`__redacted_[a-z0-9]+_[0-9a-f]{32}__`,
	`198\.19\.\d{1,3}\.\d{1,3}`, `(?:24\d|25[0-5])\.\d{1,3}\.\d{1,3}\.\d{1,3}`, // an address, a large network
	`(?:2001:db8|[45][0-9a-f]{3}):[0-9a-f:]*[0-9a-f:]`,
	`h[0-9a-f]{16}\.redacted\.test`,
	`(?i:e[0-9a-f]{12})(?:@|%40)redacted\.example\.com`,
	`eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+`,
	`base64:[A-Za-z0-9]+={0,2}`,
	`-----BEGIN [A-Z0-9 ]+-----[^-]+-----END [A-Z0-9 ]+-----`,
}, "|") + `)`)

// standsFor returns what text has in the place of secret at its beginning, "" for
// nothing that may be there.
func standsFor(secret, text string) string {
	if n := len(secret); len(text) >= n && strings.EqualFold(text[:min(6, n)], "facade") {
		return text[:n]
	}
	return stands.FindString(text)
}

// differs compares a text that the sandbox got with the user's: every byte must be as
// it was, but that something stands for each secret, everywhere the same. It returns
// what is wrong, "" for nothing.
func (p *played) differs(users, got string) string {
	u, g := users, got
	for {
		at, secret := len(u), ""
		for _, s := range p.secrets {
			if i := strings.Index(u, s); i >= 0 && (i < at || i == at && len(s) > len(secret)) {
				at, secret = i, s
			}
		}
		if !strings.HasPrefix(g, u[:at]) {
			n := common(u[:at], g)
			return fmt.Sprintf("changed at byte %d: the user has %.60q, the sandbox %.90q", len(users)-len(u)+n, u[n:], g[n:])
		}
		u, g = u[at:], g[at:]
		if secret == "" {
			if g != "" {
				return fmt.Sprintf("the sandbox has more: %.90q", g)
			}
			return ""
		}
		form := standsFor(secret, g)
		if form == "" || strings.HasPrefix(form, secret) {
			return fmt.Sprintf("%.40q stands where a secret is", g)
		}
		if first, ok := p.forms[secret]; ok && first != form {
			return fmt.Sprintf("a secret is %s here and was %s", form, first)
		}
		p.forms[secret] = form
		u, g = u[len(secret):], g[len(form):]
	}
}

// common is how many bytes a and b begin with alike.
func common(a, b string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}

// same compares one text: where says what it is.
func (p *played) same(where, users, got string) {
	p.t.Helper()
	if d := p.differs(users, got); d != "" {
		p.t.Errorf("%s: %s", where, d)
	}
}

// entry is one thing in a folder, as a program sees it.
type entry struct {
	kind, text string
	runs       bool
}

// entries is all that is in the folder root, but for the project's .git. What goes away
// while it looks isn't there.
func entries(t *testing.T, root string) map[string]entry {
	t.Helper()
	all := map[string]entry{}
	err := filepath.WalkDir(root, func(at string, d fs.DirEntry, err error) error {
		name, _ := filepath.Rel(root, at)
		if name == ".git" {
			return fs.SkipDir
		}
		var e entry
		var fi fs.FileInfo
		if err == nil && name != "." {
			fi, err = d.Info()
		}
		switch {
		case err != nil || name == ".":
		case d.IsDir():
			e.kind = "a folder"
		case d.Type()&fs.ModeSymlink != 0:
			e.kind = "a link"
			e.text, err = os.Readlink(at)
		default:
			var b []byte
			b, err = os.ReadFile(at)
			e = entry{"a file", string(b), fi.Mode()&0o100 != 0}
		}
		if errors.Is(err, fs.ErrNotExist) && name != "." {
			return nil
		}
		if err == nil && name != "." {
			all[name] = e
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// gap is what is wrong with a file in the sandbox today, and why.
type gap struct {
	kind testkit.Gap
	why  string
}

// sees compares the whole project with what the sandbox has of it. known are the files
// that are missing or changed there today: each stays a recorded gap until it is right.
func (p *played) sees(when string, known map[string]gap) {
	p.t.Helper()
	wrong := p.wrong()
	for name, g := range known {
		testkit.Check(p.t, g.kind, wrong[name] == "", "%s: %s: %s (%s)", when, name, wrong[name], g.why)
		delete(wrong, name)
	}
	for name, what := range wrong {
		p.t.Errorf("%s: %s: %s", when, name, what)
	}
}

// wrong is what the sandbox has otherwise than the user, by name.
func (p *played) wrong() map[string]string {
	p.t.Helper()
	users, sandbox := entries(p.t, p.ws), entries(p.t, p.view)
	wrong := map[string]string{}
	for name, g := range sandbox {
		p.given("the file "+name, g.text)
		if _, ok := users[name]; !ok {
			wrong[name] = "the sandbox has it, and the user doesn't"
		}
	}
	for name, u := range users {
		g, there := sandbox[name]
		what := ""
		switch {
		case !there:
			what = "it isn't in the sandbox"
		case u.kind != g.kind || u.runs != g.runs:
			what = fmt.Sprintf("it is %s (it runs: %v), in the sandbox %s (%v)", u.kind, u.runs, g.kind, g.runs)
		default:
			what = p.differs(u.text, g.text)
		}
		if what != "" {
			wrong[name] = what
		}
	}
	return wrong
}

// given keeps a text that the sandbox got, for the end. from says where it had it.
func (p *played) given(from, text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.got[text]; !ok {
		p.got[text] = from
	}
}

// givenFiles is given for a file, or for all in a folder.
func (p *played) givenFiles(from, at string) {
	filepath.WalkDir(at, func(at string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(at)
			p.given(from+" ("+filepath.Base(at)+")", string(b))
		}
		return nil
	})
}

// listen is given for a text that comes piece by piece: they are written to what it
// returns.
func (p *played) listen(from string) *said {
	s := &said{}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hears[s] = from
	return s
}

// noSecretGot fails the test for each text with a secret in it that the sandbox got since
// it was called last.
func (p *played) noSecretGot() {
	p.t.Helper()
	for _, s := range p.secretsGot() {
		p.t.Error(s)
	}
}

func (p *played) secretsGot() (all []string) {
	p.t.Helper()
	for name, e := range entries(p.t, p.view) {
		p.given("the file "+name, name+"\n"+e.text)
	}
	// The .git there is hollow, for programs that look for one. What git packs can't be
	// searched, so there may be nothing of the project's history.
	filepath.WalkDir(filepath.Join(p.view, ".git"), func(at string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		name, _ := filepath.Rel(p.view, at)
		if strings.HasPrefix(name, filepath.Join(".git", "objects")) {
			all = append(all, "the sandbox has "+name+" of the project's history")
		}
		p.givenFiles("the file "+name, at)
		return nil
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	for s, from := range p.hears {
		p.got[s.String()] = from
	}
	pieces, short := p.pieces()
	for text, from := range p.got {
		b := []byte(text)
		for i := 0; i+8 <= len(b); i++ {
			if spelling, ok := pieces[[8]byte(b[i:])]; ok {
				all = append(all, fmt.Sprintf("%s: the sandbox got %q, which is a piece of a secret %s", from, b[i:i+8], spelling))
				break
			}
		}
		for _, s := range short {
			if strings.Contains(text, s) {
				all = append(all, fmt.Sprintf("%s: the sandbox got %q, which is a secret", from, s))
			}
		}
	}
	clear(p.got)
	clear(p.hears)
	slices.Sort(all)
	return all
}

// pieces is every eight characters of the secrets, and how they are spelled there: as
// they are, as a URL has them, or in base64, wherever the secret begins in the text that
// was encoded. What a secret begins and ends with like its stand-in (the head of a JWT, of
// a key) says nothing of it. One with fewer than eight characters of its own is in short.
func (p *played) pieces() (pieces map[[8]byte]string, short []string) {
	pieces = map[[8]byte]string{}
	for _, secret := range p.secrets {
		s, form := secret, p.forms[secret]
		if form != "" {
			n := common(s, form)
			s, form = s[n:], form[n:]
			for s != "" && form != "" && s[len(s)-1] == form[len(form)-1] {
				s, form = s[:len(s)-1], form[:len(form)-1]
			}
		}
		if len(s) < 8 {
			short = append(short, secret)
			continue
		}
		spelled := [][2]string{{"in a URL", url.QueryEscape(s)}, {"in a URL", url.PathEscape(s)}}
		for cut := range 3 {
			whole := []byte(s[cut : cut+(len(s)-cut)/3*3])
			spelled = append(spelled, [2]string{"in base64", base64.StdEncoding.EncodeToString(whole)}, [2]string{"in base64", base64.URLEncoding.EncodeToString(whole)})
		}
		for _, sp := range append(spelled, [2]string{"as it is", s}) {
			for i, text := 0, sp[1]; i+8 <= len(text); i++ {
				pieces[[8]byte([]byte(text[i:i+8]))] = sp[0]
			}
		}
	}
	return pieces, short
}
