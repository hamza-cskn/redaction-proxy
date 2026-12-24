package launch

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net/mail"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/ca"
	"redactproxy/internal/detect"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// TestProjects gives the proxy lines of real projects and looks at what the
// sandbox gets of them. In December 2026 the workspaces of 226 public
// repositories were projected and the changed lines read: 144 of them
// stopped, as code, settings or versions had been taken for secrets.
// testdata/projects holds the lines that decided it, and next to them the
// places where such projects do keep a secret.
//
// Every file there is about one cause, told in its first lines. A case:
//
//	=== a version of four numbers is no address
//	-- gothinkster/spring-boot-realworld-example-app: build.gradle --
//	    implementation 'org.xerial:sqlite-jdbc:3.36.0.3'
//
// The sandbox has to get the text as it stands there, but for what is
// written as <%= password %>: that is a secret, made by the test, and must
// not be in the sandbox at all.
//
// To add a case, put these three lines under the cause they belong to, with
// the project, the file's own name and the lines as they are there, and run
//
//	go test ./internal/launch -run TestProjects
//
// It should fail before the fix. What else can be written:
//
//   - The first word in <%= %> is the kind of the secret: password, hex 64,
//     email; makeSecret has them all. What follows tells one from another:
//     <%= password of the mailer %>. The same words are the same secret in
//     all files of a project. After <%= hex 64, valid %> what stands in its
//     place has the kind's form as well, because a program reads it.
//     A key of several lines may stand "in one line" or "indented by 5":
//     <%= RSA key in one line, valid %>.
//   - More lines "-- project: file --" give a case more files; those of one
//     project are one workspace. "-- project: file (source) --" is a file
//     that only teaches the proxy a value: its own text is not looked at.
//   - "gap: leak", "gap: false positive" or "gap: wrong" under the title,
//     and then why: the case says what should be, and is not so yet. It
//     fails once the gap is closed (testkit.Check); then take the line away.
//   - Lines with "#" under the title are comments.
//
// The proxy reads a source file as a whole: take enough of it that brackets,
// quotes and comments have both ends, and <?php in PHP. A manifest needs the
// line above that says what its lines are, [dependencies].
//
// Agents work on this repository through the proxy, and what these files
// teach it is looked for in all others: write e<%= nothing %>.local where a
// word of our own code would be hidden.
//
// What no line of a file shows, a command of git or a file that is missing,
// is in the projects_test.go of gitexec, fsproj, discover, egress, gateway,
// postgres and sinkhole, and in projects_image_test.go here.
func TestProjects(t *testing.T) {
	files, err := filepath.Glob("testdata/projects/*.txt")
	if err != nil || len(files) == 0 {
		t.Fatalf("no cases (%v)", err)
	}
	authority := proxyCA(t)
	for _, f := range files {
		t.Run(strings.TrimSuffix(filepath.Base(f), ".txt"), func(t *testing.T) {
			for _, c := range readProjectCases(t, f) {
				t.Run(c.title, func(t *testing.T) {
					for _, p := range c.projects {
						t.Run(p.name, func(t *testing.T) {
							t.Parallel()
							p.check(t, c.gap, authority)
						})
					}
				})
			}
		})
	}
}

type projectCase struct {
	title    string
	gap      testkit.Gap
	projects []*realProject
}

type realProject struct {
	name, at string
	files    []projectFile
}

type projectFile struct {
	name, text string
	source     bool // only teaches a value
}

var projectFileRE = regexp.MustCompile(`^-- (\S+|made up[^:]*): (\S.*?)( \(source\))? --$`)

func readProjectCases(t *testing.T, name string) (cases []*projectCase) {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	titles := map[string]bool{}
	var c *projectCase
	var text *string // of the file being read
	for i, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		at := fmt.Sprintf("%s:%d", name, i+1)
		title, isTitle := strings.CutPrefix(line, "=== ")
		m := projectFileRE.FindStringSubmatch(line)
		switch {
		case isTitle:
			if titles[title] || c != nil && text == nil {
				t.Fatalf("%s: a second case of that name, or one without a file before it", at)
			}
			titles[title] = true
			c, text = &projectCase{title: title}, nil
			cases = append(cases, c)
		case c == nil: // about the cause
		case m != nil:
			i := slices.IndexFunc(c.projects, func(p *realProject) bool { return p.name == m[1] })
			if i < 0 {
				i, c.projects = len(c.projects), append(c.projects, &realProject{name: m[1], at: at})
			}
			p := c.projects[i]
			p.files = append(p.files, projectFile{name: m[2], source: m[3] != ""})
			text = &p.files[len(p.files)-1].text
		case text != nil:
			*text += line + "\n"
		case strings.HasPrefix(line, "gap: "):
			kind, why, _ := strings.Cut(line[len("gap: "):], ", ")
			c.gap = testkit.Gap(kind)
			if !slices.Contains([]testkit.Gap{testkit.Leak, testkit.FalsePositive, testkit.Wrong}, c.gap) || why == "" {
				t.Fatalf("%s: which gap, and why? %s", at, line)
			}
		case !strings.HasPrefix(line, "#"):
			t.Fatalf("%s: neither a file, a gap nor a comment: %q", at, line)
		}
	}
	for _, c := range cases {
		for _, p := range c.projects {
			for i := range p.files {
				p.files[i].text = strings.TrimRight(p.files[i].text, "\n") + "\n"
			}
		}
	}
	return cases
}

var placeRE = regexp.MustCompile(`<%= ([^%\n]+?)(, valid)? %>`)

func (p *realProject) check(t *testing.T, gap testkit.Gap, authority *ca.CA) {
	secrets := map[string]madeSecret{}
	real := map[string]string{}
	for _, f := range p.files {
		real[f.name] = placeRE.ReplaceAllStringFunc(f.text, func(place string) string {
			m := placeRE.FindStringSubmatch(place)
			words := m[1]
			if _, ok := secrets[words]; !ok {
				secrets[words] = makeSecret(t, words, p.name)
			}
			if m[2] != "" && secrets[words].valid == nil {
				t.Fatalf("%s: %s: no form is known", p.at, place)
			}
			return secrets[words].text
		})
	}
	proj := sandboxCopy(t, authority, real)

	shown, changed := "", ""
	for name, text := range proj {
		for words, s := range secrets {
			if part, ok := s.shown(name + "\n" + text); ok {
				shown += fmt.Sprintf("\n%s shows the %s:%s", name, words, linesWith(text, part))
			}
		}
	}
	for _, f := range p.files {
		got, ok := proj[f.name]
		switch {
		case f.source:
		case !ok:
			changed += fmt.Sprintf("\n%s is not in the sandbox under this name", f.name)
		default:
			changed += otherThanSecrets(f, got, secrets)
		}
	}
	switch {
	case gap == testkit.Leak:
		testkit.Check(t, gap, shown == "", "%s%s", p.at, shown)
		testkit.Check(t, testkit.Works, changed == "", "%s%s", p.at, changed)
	default:
		testkit.Check(t, testkit.Works, shown == "", "%s%s", p.at, shown)
		testkit.Check(t, gap, changed == "", "%s%s", p.at, changed)
	}
}

// otherThanSecrets says where got differs from the text of f other than by
// what stands in the place of a secret, and where that has no valid form.
func otherThanSecrets(f projectFile, got string, secrets map[string]madeSecret) (out string) {
	parts := placeRE.Split(f.text, -1)
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	// A stand-in may have several lines, as a secret may.
	re := regexp.MustCompile(`\A` + strings.Join(parts, `((?s:.*?))`) + `\z`)
	if m := re.FindStringSubmatch(got); m != nil {
		for i, place := range placeRE.FindAllStringSubmatch(f.text, -1) {
			s := secrets[place[1]]
			if s.plain && m[i+1] != s.text || place[2] != "" && !s.valid(m[i+1]) {
				out += fmt.Sprintf("\n%s: %s in the place of the %s", f.name, m[i+1], place[1])
			}
		}
		return out
	}
	want, have := strings.Split(f.text, "\n"), strings.Split(got, "\n")
	for i := range max(len(want), len(have)) {
		w, h := "", ""
		if i < len(want) {
			w = want[i]
		}
		if i < len(have) {
			h = have[i]
		}
		if w != h {
			out += fmt.Sprintf("\n%s\n\t- %s\n\t+ %s", f.name, w, h)
		}
	}
	return out
}

func linesWith(text, part string) (out string) {
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, part) {
			out += "\n\t" + l
		}
	}
	return out
}

// sandboxCopy is what the sandbox gets of a workspace: the launcher finds
// the values whose place says that they are secrets, and the proxy projects
// the files. It then learns one more value, as in every session some day:
// all files are redacted anew, with what they have taught each other.
func sandboxCopy(t *testing.T, authority *ca.CA, files map[string]string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	ws, proj, state := filepath.Join(dir, "ws"), filepath.Join(dir, "proj"), filepath.Join(dir, "state")
	for _, d := range []string{ws, proj, state} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for f, text := range files {
		write(t, filepath.Join(ws, f), text)
	}
	// As in a clone: git tracks every file.
	git := func(_ context.Context, args ...string) ([]byte, error) {
		if slices.Contains(args, "--cached") {
			return []byte(strings.Join(slices.Collect(maps.Keys(files)), "\x00")), nil
		}
		return nil, nil
	}
	cfg := Config{Workspace: ws, StateDir: state}
	var err error
	if cfg.discovered, err = cfg.discover(context.Background(), Deps{Log: io.Discard}); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	if _, err := scrubAll(cfg, key, "c", authority, func(string) string { return "" }, io.Discard); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(state, "store.bin"), key, "c")
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p, err := fsproj.New(fsproj.Config{Real: ws, Proj: proj, State: state, Git: git, Engine: detect.New(st, detect.Config{}), Store: st, Alarms: alarm.New(alarm.Config{Log: log}), Log: log})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Initial(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Register("later "+testkit.Entropy(20, 1), marker.Token, store.Origin{Source: store.SourceFile, Ref: "later"}); err != nil {
		t.Fatal(err)
	}
	if err := p.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	err = filepath.WalkDir(proj, func(f string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(f)
		name, _ := filepath.Rel(proj, f)
		out[filepath.ToSlash(name)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// madeSecret is what a <%= %> stands for.
type madeSecret struct {
	text   string
	hidden string            // the part no 8 characters of which may be shown
	whole  bool              // only all of it tells something: an address
	plain  bool              // no secret, only written so for the scanners: it stays
	valid  func(string) bool // whether something has the same form
}

func (s madeSecret) shown(text string) (part string, ok bool) {
	switch {
	case s.plain:
		return "", false
	case s.whole:
		return s.text, strings.Contains(text, s.text)
	}
	return testkit.FindLeak(text, s.hidden)
}

// makeSecret makes what the words in a <%= %> of a project describe.
func makeSecret(t *testing.T, words, project string) madeSecret {
	t.Helper()
	h := fnv.New64a()
	io.WriteString(h, project+"\n"+words)
	random := func(n int) string { return testkit.Entropy(n, h.Sum64()) }
	randomOf := func(letters string, n int) string {
		b := []byte(random(n))
		for i := range b {
			b[i] = letters[int(b[i])%len(letters)]
		}
		return string(b)
	}
	form := func(re string) func(string) bool { return regexp.MustCompile(`\A(?:` + re + `)\z`).MatchString }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// a secret of which a part is the same in all of its kind
	made := func(before, hidden, after, re string) madeSecret {
		return madeSecret{text: before + hidden + after, hidden: hidden, valid: form(re)}
	}
	// What has several lines may be written in one, or indented.
	lines, newline := strings.CutSuffix(words, " in one line")
	between := `\n`
	if !newline {
		var by string
		lines, by, newline = strings.Cut(words, " indented by ")
		n, _ := strconv.Atoi(by)
		between = "\n" + strings.Repeat(" ", n)
	}
	if newline {
		s := makeSecret(t, lines, project)
		valid := s.valid
		s.text = strings.ReplaceAll(s.text, "\n", between)
		s.valid = func(s string) bool {
			return strings.Contains(s, between) && valid(strings.ReplaceAll(s, between, "\n"))
		}
		return s
	}

	kind, rest, _ := strings.Cut(words, " ")
	arg, _, _ := strings.Cut(rest, " ")
	n, _ := strconv.Atoi(arg)

	switch kind {
	case "password": // for a rule that wants a capital letter and a digit
		s := made("", random(18), "", `.*`)
		s.valid = func(s string) bool { return strings.ToLower(s) != s && strings.ContainsAny(s, "0123456789") }
		return s
	case "token":
		return made("", random(36), "", `[!-~]+`)
	case "chars": // as many as somebody wants, no more and no less
		return made("", random(n), "", fmt.Sprintf(`[!-~]{%d}`, n))
	case "hex":
		return made("", fmt.Sprintf("%x", random(n/2)), "", fmt.Sprintf(`[0-9a-f]{%d}`, n))
	case "base64": // of n bytes
		s := made("", base64.StdEncoding.EncodeToString([]byte(random(n))), "", `.*`)
		s.valid = func(s string) bool {
			b, err := base64.StdEncoding.DecodeString(s)
			return err == nil && len(b) == n
		}
		return s
	case "email": // the one given, or any
		if !strings.Contains(arg, "@") {
			arg = "jo." + strings.ToLower(random(8)) + "@acme-tools.io"
		}
		return madeSecret{text: arg, whole: true, valid: func(s string) bool {
			a, err := mail.ParseAddress(s)
			return err == nil && a.Address == s && strings.Contains(s[strings.Index(s, "@"):], ".")
		}}
	case "address": // the one given; for a public one a public one
		public := func(a netip.Addr) bool {
			return a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("198.18.0.0/15").Contains(a)
		}
		want := public(netip.MustParseAddr(arg))
		return madeSecret{text: arg, whole: true, valid: func(s string) bool { a, err := netip.ParseAddr(s); return err == nil && public(a) == want }}
	case "network": // the one given
		want := netip.MustParsePrefix(arg)
		return madeSecret{text: arg, whole: true, valid: func(s string) bool {
			p, err := netip.ParsePrefix(s)
			return err == nil && p.Masked() == p && p.Bits() == want.Bits()
		}}

	case "bot": // token of Telegram
		return made("7412345678:", "AAE"+random(32), "", `\d+:[\w-]{35}`)
	case "aws": // key
		return made("AKIA", randomOf("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16), "", `(AKIA|ASIA)[A-Z2-7]{16}`)
	case "age": // key
		letters := "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"
		return made("AGE-SECRET-KEY-1", randomOf(letters, 58), "", `AGE-SECRET-KEY-1[`+letters+`]{58}`)
	case "bcrypt": // hash
		return made("$2b$12$", random(53), "", `\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}`)
	case "salt": // of the bcrypt hash in hex, the first 29 characters of it
		s := makeSecret(t, "bcrypt hash", project)
		return made(fmt.Sprintf("%X", s.text[:7]), fmt.Sprintf("%X", s.text[7:29]), "", `(?i)[0-9a-f]{58}`)
	case "argon2": // hash
		return made("$argon2id$v=19$m=65536,t=3,p=4$", random(22)+"$"+random(43), "", `\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+\$[\w+/]+\$[\w+/]+`)
	case "django": // hash
		return made("pbkdf2_sha256$600000$", random(22)+"$"+random(43), "=", `pbkdf2_sha256\$\d+\$\w+\$[\w+/]{43}=`)

	case "PGP": // key; no more than its lines, as nothing here can read one
		begin, end := testkit.PEM("BEGIN PGP PRIVATE KEY BLOCK")+"\n\n", "\n"+testkit.PEM("END PGP PRIVATE KEY BLOCK")
		s := made(begin, random(64)+"\n"+random(60), "=\n=njUN"+end, "")
		s.valid = func(s string) bool { return strings.HasPrefix(s, begin) && strings.HasSuffix(s, end) }
		return s
	case "EC": // key
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		must(err)
		der, err := x509.MarshalECPrivateKey(key)
		must(err)
		return madeKey("EC PRIVATE KEY", der)
	case "Ed25519": // key
		_, key, err := ed25519.GenerateKey(rand.Reader)
		must(err)
		der, err := x509.MarshalPKCS8PrivateKey(key)
		must(err)
		return madeKey("PRIVATE KEY", der)
	case "RSA": // key
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		must(err)
		return madeKey("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	case "RSA-PSS": // key; Go writes none, so an RSA key with this algorithm's number
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		must(err)
		der, err := x509.MarshalPKCS8PrivateKey(key)
		must(err)
		return madeKey("PRIVATE KEY", bytes.Replace(der, []byte(numberOfRSA), []byte(numberOfPSS), 1))
	case "DSA": // key
		num := func(n int) *big.Int { return new(big.Int).SetBytes([]byte(random(n))) }
		der, err := asn1.Marshal(dsaKey{0, num(128), num(20), num(127), num(126), num(19)})
		must(err)
		return madeKey("DSA PRIVATE KEY", der)
	case "public": // key
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(err)
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		must(err)
		return madeSecret{text: strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))), plain: true}

	case "BEGIN", "END": // the line around a key, which alone is none
		return madeSecret{text: testkit.PEM(words), plain: true}
	case "pk_test": // Clerk's key for a page, which names the project
		return madeSecret{text: "pk_test_" + base64.StdEncoding.EncodeToString([]byte("main-owl-12.clerk.accounts.dev$")), plain: true}
	case "nothing": // see TestProjects
		return madeSecret{plain: true}
	case "code": // n bytes of it
		return madeSecret{text: strings.Repeat("\tnext();\n", n/9), plain: true}
	}
	t.Fatalf("<%%= %s %%>: no such kind of secret", words)
	return madeSecret{}
}

// madeKey is a private key in PEM. What stands in its place has to be one of
// the same algorithm; the name in its first line may be another.
func madeKey(name string, der []byte) madeSecret {
	text := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: name, Bytes: der})))
	// All keys of a kind begin alike: a line from the middle tells them apart.
	lines := strings.Split(text, "\n")
	hidden := lines[len(lines)/2]
	if len(lines) == 3 { // Ed25519's only line, whose first 16 bytes are the algorithm's
		hidden = hidden[22:]
	}
	return madeSecret{text: text, hidden: hidden, valid: func(s string) bool {
		b, _ := pem.Decode([]byte(s))
		return b != nil && algorithm(b.Bytes) == algorithm(der)
	}}
}

const (
	numberOfRSA = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
	numberOfPSS = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a"
)

type dsaKey struct {
	Version       int
	P, Q, G, Y, X *big.Int
}

func algorithm(der []byte) string {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return fmt.Sprintf("%T", key)
	}
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return fmt.Sprintf("%T", key)
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return fmt.Sprintf("%T", key)
	}
	// Go reads neither of these.
	if bytes.Contains(der, []byte(numberOfPSS)) {
		return "RSA-PSS"
	}
	if _, err := asn1.Unmarshal(der, &dsaKey{}); err == nil {
		return "DSA"
	}
	return "none"
}
