package detect

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/jsontree"
	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// Behaviour of the detector on certificates and keys: every PEM label,
// broken armor, key material without armor, and tool output about keys.
// Public keys and certificates are sensitive too: they identify the owner's
// infrastructure. The key formats (SSH, JWK, PGP, PuTTY, age, WireGuard) are
// in behavior_key_test.go; the key fixtures (keyFix) too.

// certCase is one input with its wanted outcome.
type certCase struct {
	name    string
	text    string
	profile Profile
	secrets []string // no 8-character piece of these may be left
	keep    []string // these must stay readable
	// want is the whole wanted output, with each marker written as [type].
	// It is compared only when nothing leaks and nothing in keep is lost,
	// so it checks the marker types and the exact spans.
	want string
	same bool // the text must come out unchanged

	leak, fp, span testkit.Gap
}

const (
	certBefore = "the line before"
	certAfter  = "the line after"
)

var (
	certAround   = []string{certBefore, certAfter}
	certMarkerRE = regexp.MustCompile(`__redacted_([a-z0-9]+)_[0-9a-f]{32}__`)
)

// certView writes each marker as [type].
func certView(s string) string { return certMarkerRE.ReplaceAllString(s, "[$1]") }

func certClean(out string, c certCase) bool {
	for _, s := range c.secrets {
		if _, ok := testkit.FindLeak(out, s); ok {
			return false
		}
	}
	for _, k := range c.keep {
		if !strings.Contains(out, k) {
			return false
		}
	}
	return true
}

func certRun(t *testing.T, cases []certCase) {
	t.Helper()
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.name] {
			t.Fatalf("two cases are named %q", c.name)
		}
		seen[c.name] = true
		t.Run(c.name, func(t *testing.T) {
			if c.same {
				expectKept(t, c.fp, Config{}, c.text, c.profile)
				return
			}
			res := expectRedacted(t, c.leak, Config{}, c.text, c.profile, c.secrets...)
			if len(c.keep) > 0 {
				expectKept(t, c.fp, Config{}, c.text, c.profile, c.keep...)
			}
			if c.want != "" && certClean(res.Text, c) {
				got := certView(res.Text)
				testkit.Check(t, c.span, got == c.want, "output %q, want %q", got, c.want)
			}
		})
	}
}

// certGap marks a case with its known gaps.
func certGap(c certCase, leak, fp, span testkit.Gap) certCase {
	c.leak, c.fp, c.span = leak, fp, span
	return c
}

// certWrap splits s into lines of width characters.
func certWrap(s string, width int) []string {
	var out []string
	for len(s) > width {
		out = append(out, s[:width])
		s = s[width:]
	}
	return append(out, s)
}

// certLines returns the base64 body lines of a PEM block holding der.
func certLines(der []byte) []string {
	return certWrap(base64.StdEncoding.EncodeToString(der), 64)
}

func certBlock(label string, der []byte) string {
	return testkit.PEM("BEGIN "+label) + "\n" + strings.Join(certLines(der), "\n") + "\n" + testkit.PEM("END "+label)
}

// certWhole wants a well-formed block replaced by exactly one marker of typ,
// armor lines included, and the lines around it kept byte for byte.
func certWhole(name, label string, der []byte, typ marker.Type) certCase {
	return certCase{name: name,
		text:    certBefore + "\n" + certBlock(label, der) + "\n" + certAfter + "\n",
		secrets: certLines(der), keep: certAround,
		want: certBefore + "\n[" + string(typ) + "]\n" + certAfter + "\n"}
}

func TestBehaviorCertPEMLabels(t *testing.T) {
	f := keyFix()
	c := marker.Certificate
	leaf, ca := certBlock("CERTIFICATE", f.cert), certBlock("CERTIFICATE", f.ca)
	key := certBlock("PRIVATE KEY", f.rsaPKCS8)
	certRun(t, []certCase{
		certWhole("CERTIFICATE", "CERTIFICATE", f.cert, c),
		certWhole("CERTIFICATE (Ed25519 CA)", "CERTIFICATE", f.ca, c),
		certWhole("TRUSTED CERTIFICATE", "TRUSTED CERTIFICATE", f.cert, c),
		certWhole("X509 CERTIFICATE", "X509 CERTIFICATE", f.cert, c),
		certWhole("CERTIFICATE REQUEST", "CERTIFICATE REQUEST", f.csr, c),
		certWhole("NEW CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST", f.csr, c),
		// A CRL names the issuer and the revoked serial numbers; PKCS7 and
		// CMS blocks carry whole certificates.
		certGap(certWhole("X509 CRL", "X509 CRL", f.crl, c), testkit.Leak, "", ""),
		certGap(certWhole("PKCS7", "PKCS7", f.p7, c), testkit.Leak, "", ""),
		certGap(certWhole("CMS", "CMS", f.p7, c), testkit.Leak, "", ""),
		certGap(certWhole("ATTRIBUTE CERTIFICATE", "ATTRIBUTE CERTIFICATE", f.p7, c), testkit.Leak, "", ""),

		{name: "certificate chain: one marker per block", text: certBefore + "\n" + leaf + "\n" + ca + "\n" + ca + "\n" + certAfter + "\n",
			secrets: append(certLines(f.cert), certLines(f.ca)...), keep: certAround,
			want: certBefore + "\n[certificate]\n[certificate]\n[certificate]\n" + certAfter + "\n"},
		{name: "certificate chain with comment lines between the blocks", text: "# leaf\n" + leaf + "\n# issuer\n" + ca + "\n",
			secrets: append(certLines(f.cert), certLines(f.ca)...), want: "# leaf\n[certificate]\n# issuer\n[certificate]\n"},
		{name: "combined file: key then certificate", text: key + "\n" + leaf + "\n",
			secrets: append(certLines(f.rsaPKCS8), certLines(f.cert)...), want: "[privatekey]\n[certificate]\n"},
		{name: "combined file: certificate then key", text: leaf + "\n" + key + "\n",
			secrets: append(certLines(f.rsaPKCS8), certLines(f.cert)...), want: "[certificate]\n[privatekey]\n"},
		// `openssl pkcs12 -nodes` output: attribute lines before each block.
		{name: "bag attributes before the blocks", text: "Bag Attributes\n    friendlyName: web\nsubject=CN = db.prod.internal\nissuer=CN = Test Root\n" + leaf +
			"\nBag Attributes\n    friendlyName: web\nKey Attributes: <No Attributes>\n" + key + "\n",
			secrets: append(append(certLines(f.rsaPKCS8), certLines(f.cert)...), "db.prod.internal"),
			want: "Bag Attributes\n    friendlyName: web\nsubject=CN = [hostname]\nissuer=CN = Test Root\n[certificate]" +
				"\nBag Attributes\n    friendlyName: web\nKey Attributes: <No Attributes>\n[privatekey]\n"},
		{name: "block in a Markdown code fence", text: "The cert:\n\n```\n" + leaf + "\n```\n\nDone.\n", secrets: certLines(f.cert),
			want: "The cert:\n\n```\n[certificate]\n```\n\nDone.\n"},
	})
}

// certKind is one block family for the broken-syntax matrix.
type certKind struct {
	name, label, other string // other: a label of another family
	typ                marker.Type
	der                []byte
}

func (k certKind) begin() string { return testkit.PEM("BEGIN " + k.label) }
func (k certKind) end() string   { return testkit.PEM("END " + k.label) }
func (k certKind) mark() string  { return "[" + string(k.typ) + "]" }

type certGaps struct{ leak, fp, span testkit.Gap }

// certBreak is one way to break a PEM block. build gets the body lines and
// returns the input and the wanted output ("" when only the leak and the
// kept lines are checked).
type certBreak struct {
	name  string
	build func(k certKind, l []string) (text, want string)
	keep  []string            // nil: the lines before and after
	gaps  map[string]certGaps // by kind name
}

// certPrefixed puts prefix(i) before line i of a block and the lines around it.
func certPrefixed(prefix func(i int) string) func(k certKind, l []string) (string, string) {
	return func(k certKind, l []string) (string, string) {
		lines := append(append([]string{certBefore, k.begin()}, l...), k.end(), certAfter)
		var b strings.Builder
		for i, line := range lines {
			b.WriteString(prefix(i) + line + "\n")
		}
		n := len(lines)
		return b.String(), prefix(0) + certBefore + "\n" + prefix(1) + k.mark() + "\n" + prefix(n-1) + certAfter + "\n"
	}
}

func certFixedPrefix(p string) func(k certKind, l []string) (string, string) {
	return certPrefixed(func(int) string { return p })
}

func certBreaks() []certBreak {
	nl := func(l []string) string { return strings.Join(l, "\n") }
	wrapStd := func(k certKind, inner string) string { return certBefore + "\n" + inner + "\n" + certAfter + "\n" }
	std := func(k certKind) string { return certBefore + "\n" + k.mark() + "\n" + certAfter + "\n" }
	block := func(k certKind, l []string) string { return k.begin() + "\n" + nl(l) + "\n" + k.end() }
	armor := func(edit func(string) string) func(k certKind, l []string) (string, string) {
		return func(k certKind, l []string) (string, string) {
			return wrapStd(k, edit(k.begin())+"\n"+nl(l)+"\n"+edit(k.end())), std(k)
		}
	}
	body := func(edit func(l []string) []string) func(k certKind, l []string) (string, string) {
		return func(k certKind, l []string) (string, string) {
			return wrapStd(k, block(k, edit(append([]string(nil), l...)))), std(k)
		}
	}
	d5 := strings.Repeat("-", 5)
	onlyBefore := []string{certBefore}
	all := func(g certGaps) map[string]certGaps {
		return map[string]certGaps{"cert": g, "pub": g, "priv": g, "ssh": g}
	}
	// An unterminated block runs to the end of the text.
	eatsRest := all(certGaps{fp: testkit.FalsePositive})
	// With broken armor lines the block is not seen. A body that is complete
	// DER is still found by its content, but the armor lines stay; a body
	// that isn't DER (an OpenSSH key) passes whole.
	armorLost := map[string]certGaps{"cert": {span: testkit.Wrong}, "pub": {span: testkit.Wrong}, "priv": {span: testkit.Wrong}, "ssh": {leak: testkit.Leak}}

	return []certBreak{
		{name: "well formed", build: body(func(l []string) []string { return l })},

		// Missing armor lines.
		{name: "missing END, the file is cut at a line end", keep: onlyBefore, build: func(k certKind, l []string) (string, string) {
			return certBefore + "\n" + k.begin() + "\n" + nl(l[:len(l)-1]), certBefore + "\n" + k.mark()
		}},
		{name: "missing END, the body is cut in the middle of a line", keep: onlyBefore, build: func(k certKind, l []string) (string, string) {
			m := len(l) / 2
			return certBefore + "\n" + k.begin() + "\n" + nl(l[:m]) + "\n" + l[m][:20], certBefore + "\n" + k.mark()
		}},
		// The base64 run ends at the blank line: what follows is not key material.
		{name: "missing END, then a blank line and other text", gaps: eatsRest, build: func(k certKind, l []string) (string, string) {
			return certBefore + "\n" + k.begin() + "\n" + nl(l) + "\n\n" + certAfter + "\n", certBefore + "\n" + k.mark() + "\n\n" + certAfter + "\n"
		}},
		{name: "missing BEGIN, the tail of a block", gaps: map[string]certGaps{"cert": {leak: testkit.Leak}, "pub": {leak: testkit.Leak}, "priv": {fp: testkit.FalsePositive}, "ssh": {fp: testkit.FalsePositive}}, build: func(k certKind, l []string) (string, string) {
			return certBefore + "\n\n" + nl(l[1:]) + "\n" + k.end() + "\n" + certAfter + "\n", certBefore + "\n\n" + k.mark() + "\n" + certAfter + "\n"
		}},
		{name: "body cut in the middle of a line, END present", build: func(k certKind, l []string) (string, string) {
			m := len(l) / 2
			return wrapStd(k, k.begin()+"\n"+nl(l[:m])+"\n"+l[m][:20]+"\n"+k.end()), std(k)
		}},
		{name: "END label of another block type", gaps: eatsRest, build: func(k certKind, l []string) (string, string) {
			return wrapStd(k, k.begin()+"\n"+nl(l)+"\n"+testkit.PEM("END "+k.other)), std(k)
		}},
		{name: "two blocks glued without a line break", build: func(k certKind, l []string) (string, string) {
			return wrapStd(k, block(k, l)+block(k, l)), certBefore + "\n" + k.mark() + k.mark() + "\n" + certAfter + "\n"
		}},
		{name: "a second BEGIN before the first END", build: func(k certKind, l []string) (string, string) {
			return wrapStd(k, k.begin()+"\n"+nl(l[:2])+"\n"+block(k, l)), std(k)
		}},

		// Broken armor lines.
		{name: "four dashes", gaps: armorLost, build: armor(func(a string) string { return a[1 : len(a)-1] })},
		// The extra dashes stay outside the marker.
		{name: "six dashes", build: func(k certKind, l []string) (string, string) {
			return wrapStd(k, "-"+k.begin()+"-\n"+nl(l)+"\n-"+k.end()+"-"), certBefore + "\n-" + k.mark() + "-\n" + certAfter + "\n"
		}},
		{name: "lower-case label", gaps: armorLost, build: armor(strings.ToLower)},
		{name: "spaces inside the dashes", gaps: armorLost, build: armor(func(a string) string { return d5 + " " + strings.Trim(a, "-") + " " + d5 })},
		{name: "two spaces in the label", gaps: armorLost, build: armor(func(a string) string { return strings.Replace(a, " ", "  ", 1) })},
		{name: "trailing spaces after the armor lines", build: func(k certKind, l []string) (string, string) {
			return wrapStd(k, k.begin()+"  \n"+nl(l)+"\n"+k.end()+"  "), certBefore + "\n" + k.mark() + "  \n" + certAfter + "\n"
		}},
		// Word processors and chat tools turn "--" into a dash character.
		{name: "typographic dashes", gaps: armorLost, build: armor(func(a string) string { return strings.ReplaceAll(a, d5, "\u2014\u2014-") })},

		// Line prefixes, as tools print a file.
		{name: "indented by four spaces (YAML block scalar)", build: certFixedPrefix("    ")},
		{name: "indented by a tab", build: certFixedPrefix("\t")},
		{name: "quoted with > (mail, Markdown)", build: certFixedPrefix("> ")},
		{name: "commented out with #", build: certFixedPrefix("# ")},
		{name: "git diff: added lines", build: certFixedPrefix("+")},
		{name: "git diff: removed lines", build: certFixedPrefix("-")},
		{name: "git diff: context lines", build: certFixedPrefix(" ")},
		{name: "cat -n line numbers", build: certPrefixed(func(i int) string { return fmt.Sprintf("%6d\t", i+1) })},
		{name: "grep -n prefix", build: certPrefixed(func(i int) string { return fmt.Sprintf("deploy/tls/server.pem:%d:", i+1) })},
		{name: "git blame prefix", build: certPrefixed(func(i int) string { return fmt.Sprintf("a1b2c3d4 (Dev 2024-03-01 %2d) ", i+1) })},
		{name: "lines of a string concatenation in code", build: func(k certKind, l []string) (string, string) {
			var b strings.Builder
			for _, line := range append(append([]string{k.begin()}, l...), k.end()) {
				b.WriteString("\t\"" + line + "\\n\" +\n")
			}
			return certBefore + "\nconst pem = \"\" +\n" + b.String() + "\t\"\"\n" + certAfter + "\n",
				certBefore + "\nconst pem = \"\" +\n\t\"" + k.mark() + "\\n\" +\n\t\"\"\n" + certAfter + "\n"
		}},

		// Line ends.
		{name: "CRLF line ends", build: func(k certKind, l []string) (string, string) {
			return certBefore + "\r\n" + k.begin() + "\r\n" + strings.Join(l, "\r\n") + "\r\n" + k.end() + "\r\n" + certAfter + "\r\n",
				certBefore + "\r\n" + k.mark() + "\r\n" + certAfter + "\r\n"
		}},
		{name: "one line with literal backslash-n (env var)", build: func(k certKind, l []string) (string, string) {
			return certBefore + "\nPEM_BLOCK=\"" + k.begin() + `\n` + strings.Join(l, `\n`) + `\n` + k.end() + `\n` + "\"\n" + certAfter + "\n",
				certBefore + "\nPEM_BLOCK=\"" + k.mark() + `\n` + "\"\n" + certAfter + "\n"
		}},
		{name: "one line with doubled backslash-n", build: func(k certKind, l []string) (string, string) {
			return certBefore + "\nPEM_BLOCK=\"" + k.begin() + `\\n` + strings.Join(l, `\\n`) + `\\n` + k.end() + `\\n` + "\"\n" + certAfter + "\n",
				certBefore + "\nPEM_BLOCK=\"" + k.mark() + `\\n` + "\"\n" + certAfter + "\n"
		}},
		{name: "a JSON string value", build: func(k certKind, l []string) (string, string) {
			return testkit.Stringify(jsontree.Obj("note", certBefore, "pem", block(k, l)+"\n", "tail", certAfter)),
				testkit.Stringify(jsontree.Obj("note", certBefore, "pem", k.mark()+"\n", "tail", certAfter))
		}},
		{name: "lines joined with spaces", build: func(k certKind, l []string) (string, string) {
			return wrapStd(k, k.begin()+" "+strings.Join(l, " ")+" "+k.end()), std(k)
		}},
		{name: "lines joined with nothing", build: func(k certKind, l []string) (string, string) {
			return wrapStd(k, k.begin()+strings.Join(l, "")+k.end()), std(k)
		}},

		// Broken body.
		{name: "one corrupted character in the body", build: body(func(l []string) []string {
			l[1] = l[1][:30] + "*" + l[1][31:]
			return l
		})},
		{name: "wrong padding", build: body(func(l []string) []string {
			l[len(l)-1] = strings.TrimRight(l[len(l)-1], "=") + "==="
			return l
		})},
		{name: "a blank line inside the body", build: body(func(l []string) []string {
			m := len(l) / 2
			return append(append(append([]string(nil), l[:m]...), ""), l[m:]...)
		})},
	}
}

func TestBehaviorCertBrokenSyntax(t *testing.T) {
	f := keyFix()
	kinds := []certKind{
		{name: "cert", label: "CERTIFICATE", other: "PUBLIC KEY", typ: marker.Certificate, der: f.cert},
		{name: "pub", label: "PUBLIC KEY", other: "CERTIFICATE", typ: marker.PublicKey, der: f.rsaPKIX},
		{name: "priv", label: "PRIVATE KEY", other: "CERTIFICATE", typ: marker.PrivateKey, der: f.rsaPKCS8},
		// A body that is not DER: nothing but the armor lines gives it away.
		{name: "ssh", label: "OPENSSH PRIVATE KEY", other: "CERTIFICATE", typ: marker.PrivateKey, der: f.openssh},
	}
	var cases []certCase
	for _, b := range certBreaks() {
		for _, k := range kinds {
			lines := certLines(k.der)
			text, want := b.build(k, lines)
			keep := b.keep
			if keep == nil {
				keep = certAround
			}
			g := b.gaps[k.name]
			cases = append(cases, certCase{name: b.name + "/" + k.name, text: text, want: want, secrets: lines, keep: keep,
				leak: g.leak, fp: g.fp, span: g.span})
		}
	}
	certRun(t, cases)
}

// certCode returns n lines of harmless code.
func certCode(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "func step%04d(w io.Writer) error { return emit(w, %d) }\n", i, i)
	}
	return b.String()
}

// An armor line without its other half must not swallow the document. Each
// case puts 400 lines of code after (or before) the armor line and wants
// all of it kept; the log says how many lines are redacted today.
func TestBehaviorCertUnterminatedReach(t *testing.T) {
	f := keyFix()
	code := certCode(400)
	codeLines := strings.SplitAfter(strings.TrimSuffix(code, "\n"), "\n")
	if res, _ := redactFresh(t, Config{}, code, ProfileDefault); res.Text != code {
		t.Fatalf("the code alone is changed")
	}
	bC, bPub, bPriv, bSSH := testkit.PEM("BEGIN CERTIFICATE"), testkit.PEM("BEGIN PUBLIC KEY"), testkit.PEM("BEGIN PRIVATE KEY"), testkit.PEM("BEGIN OPENSSH PRIVATE KEY")
	eC, ePriv := testkit.PEM("END CERTIFICATE"), testkit.PEM("END PRIVATE KEY")
	certL, pubL, privL := certLines(f.cert)[:3], certLines(f.rsaPKIX)[:3], certLines(f.rsaPKCS8)[:3]
	cut := func(begin string, l []string) string { return begin + "\n" + strings.Join(l, "\n") + "\n\n" }

	for _, c := range []struct {
		name         string
		head, tail   string // the text is head + code + tail
		secrets      []string
		leak, eaten  testkit.Gap
		wantHeadKept bool // the head is harmless and must stay too
	}{
		{name: "cut certificate file, then code", head: cut(bC, certL), secrets: certL, eaten: testkit.FalsePositive},
		{name: "cut public key file, then code", head: cut(bPub, pubL), secrets: pubL, eaten: testkit.FalsePositive},
		{name: "cut private key file, then code", head: cut(bPriv, privL), secrets: privL, eaten: testkit.FalsePositive},
		{name: "BEGIN CERTIFICATE named in prose, then code", head: "Look for the " + bC + " line in the bundle.\n", wantHeadKept: true, eaten: testkit.FalsePositive},
		{name: "BEGIN PUBLIC KEY named in prose, then code", head: "Look for the " + bPub + " line in the file.\n", wantHeadKept: true, eaten: testkit.FalsePositive},
		{name: "BEGIN PRIVATE KEY named in prose, then code", head: "Never commit a file with a " + bPriv + " line.\n", wantHeadKept: true, eaten: testkit.FalsePositive},
		{name: "BEGIN OPENSSH PRIVATE KEY named in prose, then code", head: "The file starts with " + bSSH + ".\n", wantHeadKept: true, eaten: testkit.FalsePositive},
		{name: "BEGIN CERTIFICATE in a string literal of the code", head: "if strings.Contains(data, \"" + bC + "\") { return parse(data) }\n", wantHeadKept: true, eaten: testkit.FalsePositive},
		{name: "BEGIN CERTIFICATE in a grep command, then its output", head: "$ grep -c -- '" + bC + "' bundle.pem\n3\n", wantHeadKept: true, eaten: testkit.FalsePositive},
		{name: "PuTTY header named in prose, then code", head: "A .ppk file starts with PuTTY-User-Key-File-3: and the key type.\n", wantHeadKept: true, eaten: testkit.FalsePositive},
		// Both armor lines in one sentence: only the words between them are at stake.
		{name: "BEGIN and END CERTIFICATE named in one sentence, then code", head: "Copy everything between " + bC + " and " + eC + ".\n", wantHeadKept: true, eaten: testkit.FalsePositive},
		{name: "awk range over both armor lines, then code", head: "awk '/" + bC + "/,/" + eC + "/' bundle.pem\n", wantHeadKept: true, eaten: testkit.FalsePositive},
		// Look-alikes that must never match.
		{name: "armor built from pieces in code", head: "block := \"-----BEGIN \" + label + \"-----\\n\"\nre := `-----BEGIN (RSA |EC )?PRIVATE KEY-----`\n", wantHeadKept: true},
		{name: "label without dashes", head: "pem.Block{Type: \"CERTIFICATE\"} and the words BEGIN PRIVATE KEY alone.\n", wantHeadKept: true},

		{name: "code, then END PRIVATE KEY named in prose", tail: "The key file must end with the " + ePriv + " line.\n", wantHeadKept: true, eaten: testkit.FalsePositive},
		{name: "code, then END CERTIFICATE named in prose", tail: "The bundle must end with the " + eC + " line.\n", wantHeadKept: true},
		{name: "code, then the tail of a private key block", tail: "\n" + strings.Join(privL, "\n") + "\n" + ePriv + "\n", secrets: privL, eaten: testkit.FalsePositive},
		{name: "code, then the tail of a certificate block", tail: "\n" + strings.Join(certL, "\n") + "\n" + eC + "\n", secrets: certL, leak: testkit.Leak},
	} {
		t.Run(c.name, func(t *testing.T) {
			text := c.head + code + c.tail
			res, _ := redactFresh(t, Config{}, text, ProfileDefault)
			leaked := ""
			for _, s := range c.secrets {
				if w, ok := testkit.FindLeak(res.Text, s); ok {
					leaked = w
				}
			}
			testkit.Check(t, c.leak, leaked == "", "%q of the key body is left", leaked)
			lost := 0
			for _, l := range codeLines {
				if !strings.Contains(res.Text, l) {
					lost++
				}
			}
			harmless := lost == 0
			if c.wantHeadKept {
				harmless = res.Text == text
			}
			testkit.Check(t, c.eaten, harmless, "%d of %d code lines are redacted; %d of %d bytes are left, %d markers",
				lost, len(codeLines), len(res.Text), len(text), testkit.Markers(res.Text))
		})
	}

	// The reach has no limit: with 3000 lines of code after the armor line,
	// all 3000 go. Wanted: all kept.
	long := certCode(3000)
	for _, c := range []struct{ name, head string }{
		{"cut private key file, then 3000 lines of code", cut(bPriv, privL)},
		{"cut certificate file, then 3000 lines of code", cut(bC, certL)},
		{"BEGIN CERTIFICATE named in prose, then 3000 lines of code", "Look for the " + bC + " line in the bundle.\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, _ := redactFresh(t, Config{}, c.head+long, ProfileDefault)
			kept := strings.Count(res.Text, "func step")
			testkit.Check(t, testkit.FalsePositive, kept == 3000, "%d of 3000 code lines are redacted; %d of %d bytes are left, %d markers",
				3000-kept, len(res.Text), len(c.head)+len(long), testkit.Markers(res.Text))
		})
	}

	// In a JSON document the damage stops at the end of the string.
	doc := func(first string) string {
		return testkit.Stringify(jsontree.Obj("messages", jsontree.Array{
			jsontree.Obj("role", "user", "content", first),
			jsontree.Obj("role", "assistant", "content", code),
		}))
	}
	certRun(t, []certCase{
		{name: "JSON: an unterminated block ends with its string", text: doc("Look for the " + bC + " line"), keep: []string{`"content":"func step0000`, "func step0399"}},
		{name: "JSON: the rest of the string with the armor line is kept", text: doc("Look for the " + bC + " line, then run the tests."),
			keep: []string{"then run the tests."}, fp: testkit.FalsePositive},
		// Debatable: an armor line alone is no secret, but redacting it costs nothing.
		{name: "a BEGIN line with nothing after it: the text before is kept", text: certBefore + "\n" + bC + "\n", keep: []string{certBefore}},
		{name: "a BEGIN PRIVATE KEY line with nothing after it: the text before is kept", text: certBefore + "\n" + bPriv, keep: []string{certBefore}},
	})
}

func certB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// certColonHex writes b as openssl does: hex pairs joined by colons, perLine
// pairs per line, each line indented.
func certColonHex(b []byte, perLine int, indent string) []string {
	var out []string
	for len(b) > 0 {
		n := min(perLine, len(b))
		parts := make([]string, n)
		for i := range parts {
			parts[i] = hex.EncodeToString(b[i : i+1])
		}
		line := indent + strings.Join(parts, ":")
		if b = b[n:]; len(b) > 0 {
			line += ":"
		}
		out = append(out, line)
	}
	return out
}

func certTrim(lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = strings.Trim(l, " :")
	}
	return out
}

// Key material without armor lines.
func TestBehaviorCertNoArmor(t *testing.T) {
	f := keyFix()
	_, _, _, pfx := derFixtures(t)
	cert, key, pub := certB64(f.cert), certB64(f.rsaPKCS8), certB64(f.rsaPKIX)
	certL, keyL := certLines(f.cert), certLines(f.rsaPKCS8)
	nl := func(l []string) string { return strings.Join(l, "\n") }
	indent := func(l []string, p string) string { return p + strings.Join(l, "\n"+p) }
	pemCert, pemKey, pemCA := certBlock("CERTIFICATE", f.cert)+"\n", certBlock("PRIVATE KEY", f.rsaPKCS8)+"\n", certBlock("CERTIFICATE", f.ca)+"\n"
	b64Cert, b64Key, b64CA := certB64([]byte(pemCert)), certB64([]byte(pemKey)), certB64([]byte(pemCA))
	openssh := certB64(f.openssh)
	jks := certB64(append([]byte{0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2, 0, 0, 0, 1}, keyBytes("jks", 900)...))
	hexKey := hex.EncodeToString(f.rsaPKCS8)
	twice := certB64([]byte(b64Key))
	thrice := certB64([]byte(twice))

	k8s := func(crt, k, ca string) string {
		return "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: web-tls\ndata:\n  tls.crt: " + crt + "\n  tls.key: " + k + "\n  ca.crt: " + ca + "\n"
	}
	kubeconfig := func(ca, crt, k string) string {
		return "clusters:\n- cluster:\n    certificate-authority-data: " + ca + "\n  name: prod\nusers:\n- name: admin\n  user:\n    client-certificate-data: " + crt + "\n    client-key-data: " + k + "\n"
	}
	tfstate := func(k, crt, sshPub string) string {
		return testkit.Stringify(jsontree.Obj("version", 4, "resources", jsontree.Array{jsontree.Obj("type", "tls_private_key", "instances", jsontree.Array{
			jsontree.Obj("attributes", jsontree.Obj("algorithm", "RSA", "private_key_pem", k, "cert_pem", crt, "public_key_openssh", sshPub)),
		})}))
	}

	certRun(t, []certCase{
		// Complete DER in base64: recognized by parsing it.
		{name: "certificate body, wrapped at 64, alone on lines", text: certBefore + "\n" + nl(certL) + "\n" + certAfter + "\n", secrets: certL, keep: certAround,
			want: certBefore + "\n[certificate]\n" + certAfter + "\n"},
		{name: "private key body, wrapped at 64, alone on lines", text: certBefore + "\n" + nl(keyL) + "\n" + certAfter + "\n", secrets: keyL, keep: certAround,
			want: certBefore + "\n[privatekey]\n" + certAfter + "\n"},
		{name: "certificate on one line in a YAML field", text: "ca_cert: " + cert + "\nport: 8443\n", secrets: []string{cert}, want: "ca_cert: [certificate]\nport: 8443\n"},
		{name: "private key on one line in a JSON field", text: `{"tls":{"key_der":"` + key + `","port":8443}}`, secrets: []string{key},
			want: `{"tls":{"key_der":"[privatekey]","port":8443}}`},
		{name: "public key on one line in a config", text: "pinned_key = \"" + pub + "\"\n", secrets: []string{pub}, want: "pinned_key = \"[publickey]\"\n"},
		{name: "certificate in SAML metadata, one line", text: "<ds:X509Certificate>" + cert + "</ds:X509Certificate>", secrets: []string{cert},
			want: "<ds:X509Certificate>[certificate]</ds:X509Certificate>"},
		{name: "certificate in a data: URI", text: "href=\"data:application/x-x509-ca-cert;base64," + cert + "\"", secrets: []string{cert},
			want: "href=\"data:application/x-x509-ca-cert;base64,[certificate]\""},
		{name: "wrapped body in a JSON string (escaped line breaks)", text: testkit.Stringify(jsontree.Obj("der", nl(keyL), "n", 1)), secrets: keyL,
			want: testkit.Stringify(jsontree.Obj("der", "[privatekey]", "n", 1))},

		// Wrapped bodies the line joiner doesn't follow.
		{name: "certificate in SAML metadata, wrapped and indented", text: "<ds:X509Certificate>\n" + indent(certL, "        ") + "\n      </ds:X509Certificate>\n",
			secrets: certL, leak: testkit.Leak},
		{name: "private key body wrapped at 60 columns", text: nl(certWrap(key, 60)) + "\n", secrets: certWrap(key, 60), want: "[privatekey]\n", leak: testkit.Leak},
		{name: "private key body wrapped with CRLF", text: strings.Join(keyL, "\r\n") + "\r\n", secrets: keyL, want: "[privatekey]\r\n"},
		{name: "private key body as quoted string pieces in code", text: "key := \"" + strings.Join(keyL, "\" +\n\t\"") + "\"\n", secrets: keyL, leak: testkit.Leak},
		// A cut body no longer parses. For a private key the cut part is still
		// most of the key.
		{name: "private key body cut after three lines", text: certBefore + "\n" + nl(keyL[:3]) + "\n" + certAfter + "\n", secrets: keyL[:3], keep: certAround,
			leak: testkit.Leak},
		{name: "private key on one line, last 10 characters missing", text: "key_der: " + key[:len(key)-10] + "\n", secrets: []string{key[:len(key)-10]}, leak: testkit.Leak},
		{name: "certificate body with URL-safe base64", text: "cert: " + base64.RawURLEncoding.EncodeToString(f.cert) + "\n",
			secrets: []string{base64.RawURLEncoding.EncodeToString(f.cert)}, leak: testkit.Leak},
		{name: "OpenSSH private key body without armor", text: "id: " + openssh + "\n", secrets: []string{openssh}, leak: testkit.Leak},

		// The PEM text itself in base64, as Kubernetes stores it.
		// In a Secret manifest the field names before the values are redacted
		// too ("tls.crt: "), so the model can't tell the fields apart.
		{name: "Kubernetes TLS Secret (tls.crt, tls.key, ca.crt)", text: k8s(b64Cert, b64Key, b64CA), secrets: []string{b64Cert, b64Key, b64CA},
			want: k8s("[certificate]", "[privatekey]", "[certificate]"), span: testkit.Wrong},
		{name: "Kubernetes TLS Secret, secret-heavy profile", profile: ProfileSecretHeavy, text: k8s(b64Cert, b64Key, b64CA), secrets: []string{b64Cert, b64Key, b64CA},
			keep: []string{"tls.crt: ", "tls.key: ", "ca.crt: ", "kind: Secret"}, fp: testkit.FalsePositive},
		{name: "kubeconfig (certificate-authority-data, client-certificate-data, client-key-data)", text: kubeconfig(b64CA, b64Cert, b64Key),
			secrets: []string{b64Cert, b64Key, b64CA}, want: kubeconfig("[certificate]", "[certificate]", "[privatekey]")},
		{name: "PEM in base64 twice", text: "value: " + twice + "\n", secrets: []string{twice}, want: "value: [privatekey]\n"},
		// Accepted leak: decoding stops after two levels.
		{name: "PEM in base64 three times", text: "value: " + thrice + "\n", secrets: []string{thrice}, leak: testkit.Leak},
		// The whole URL is one encoded run, so the host and path go with the value.
		{name: "PEM percent-encoded in a URL parameter", text: "https://ca.example.com/enroll?csr=" + url.QueryEscape(pemCert) + "&profile=web",
			secrets: certL[:1], keep: []string{"https://ca.example.com/enroll?"}, fp: testkit.FalsePositive},
		{name: "Terraform state with PEM and OpenSSH attributes", text: tfstate(pemKey, pemCert, f.sshRSA+"\n"),
			secrets: append(append(keyL, certL...), strings.Fields(f.sshRSA)[1]), want: tfstate("[privatekey]\n", "[certificate]\n", "[publickey]\n")},

		// Other encodings and containers.
		{name: "private key DER as hex", text: "key_hex = " + hexKey + "\n", secrets: []string{hexKey}, leak: testkit.Leak},
		{name: "private key DER as hex with colons", text: strings.Join(certColonHex(f.rsaPKCS8[:120], 16, ""), "\n") + "\n",
			secrets: certTrim(certColonHex(f.rsaPKCS8[:120], 16, "")), leak: testkit.Leak},
		{name: "PKCS#12 bundle, wrapped at 76", text: "keystore.p12: |\n" + wrap76(certB64(pfx)) + "\n", secrets: certWrap(certB64(pfx), 76)},
		// A Java keystore: a binary container with keys inside.
		{name: "JKS keystore in base64", text: "keystore.jks: " + jks + "\n", secrets: []string{jks}, leak: testkit.Leak},

		// Harmless base64 that starts like DER.
		{name: "the common DER prefix alone is kept", text: "Base64 certificates start with MIIC or MIID, keys with MIIE or MIIEvg.", same: true},
		{name: "base64 of other data starting with M is kept", text: "blob: M" + testkit.Entropy(200, 7) + "\n", same: true},
	})
}

// Fingerprints. Decision: a fingerprint of a key or certificate is sensitive
// like the key itself, by the project's own reason for public keys: it
// identifies the owner's infrastructure. Certificate fingerprints are
// searchable in certificate transparency logs, and SSH host key fingerprints
// in internet scan indexes. This is debatable, and no rule covers it today.
// A digest of anything else (an image, a file, a commit) must stay.
func TestBehaviorCertFingerprints(t *testing.T) {
	f := keyFix()
	upper := func(b []byte) string { return strings.ToUpper(strings.Join(certTrim(certColonHex(b, len(b), "")), "")) }
	s256, s1, m5 := sha256.Sum256(f.cert), sha1.Sum(f.cert), md5.Sum(f.cert)
	sshBlob, _ := base64.StdEncoding.DecodeString(strings.Fields(f.sshEd)[1])
	sshSum := sha256.Sum256(sshBlob)
	sshFP := base64.RawStdEncoding.EncodeToString(sshSum[:])
	sshMD5 := md5.Sum(sshBlob)
	md5FP := strings.ToLower(upper(sshMD5[:]))
	digest := hex.EncodeToString(keyBytes("digest", 32))
	leak := testkit.Leak

	certRun(t, []certCase{
		{name: "openssl x509 -fingerprint -sha256", text: "sha256 Fingerprint=" + upper(s256[:]) + "\n", secrets: []string{upper(s256[:])}, leak: leak},
		{name: "openssl x509 -fingerprint (SHA-1)", text: "SHA1 Fingerprint=" + upper(s1[:]) + "\n", secrets: []string{upper(s1[:])}, leak: leak},
		{name: "MD5 certificate fingerprint", text: "MD5 Fingerprint=" + upper(m5[:]) + "\n", secrets: []string{upper(m5[:])}, leak: leak},
		{name: "certificate fingerprint as plain hex in a pin config", text: "tls_fingerprint_sha256: " + hex.EncodeToString(s256[:]) + "\n",
			secrets: []string{hex.EncodeToString(s256[:])}, leak: leak},
		{name: "ssh-keygen -l", text: "256 SHA256:" + sshFP + " deploy (ED25519)\n", secrets: []string{sshFP}, keep: []string{"256 SHA256:", "(ED25519)"}, leak: leak},
		{name: "ssh-keygen -l -E md5", text: "256 MD5:" + md5FP + " deploy (ED25519)\n", secrets: []string{md5FP}, leak: leak},
		{name: "ssh first-connection prompt", text: "The authenticity of host 'example.com' can't be established.\nED25519 key fingerprint is SHA256:" + sshFP + ".\nAre you sure you want to continue connecting (yes/no)?\n",
			secrets: []string{sshFP}, keep: []string{"Are you sure you want to continue connecting"}, leak: leak},
		{name: "Terraform public_key_fingerprint_sha256", text: `{"public_key_fingerprint_sha256":"SHA256:` + sshFP + `"}`, secrets: []string{sshFP}, leak: leak},

		{name: "container image digest is kept", text: "FROM alpine@sha256:" + digest + "\n", same: true},
		{name: "sha256sum output is kept", text: digest + "  release.tar.gz\n", same: true},
		{name: "git commit id is kept", text: "commit " + digest[:40] + "\n", same: true},
		{name: "subresource integrity hash is kept", text: `<script src="app.js" integrity="sha384-` + keyB64("sri", 48) + `"></script>`, same: true},
		{name: "go.sum line is kept", text: "golang.org/x/crypto v0.58.0 h1:" + keyB64("gosum", 32) + "\n", same: true},
	})
}

// Human-readable output of tools about certificates and keys.
func TestBehaviorCertToolOutput(t *testing.T) {
	f := keyFix()
	host, alt, ip, mail := "vault.prod.internal", "vault.vault.svc.cluster.local", "10.20.30.40", "pki-admin@acme-corp.io"
	modulus := certColonHex(append([]byte{0}, f.rsa.N.Bytes()...), 15, "                    ")
	serial := certColonHex(keyBytes("serial", 20), 20, "            ")
	ski := strings.ToUpper(certColonHex(keyBytes("ski", 20), 20, "                ")[0])
	sig := certColonHex(keyBytes("signature", 128), 18, "        ")
	x509Text := "Certificate:\n    Data:\n        Version: 3 (0x2)\n        Serial Number:\n" + serial[0] + "\n" +
		"        Signature Algorithm: sha256WithRSAEncryption\n        Issuer: O = Acme Corp, CN = Acme Issuing CA 2\n" +
		"        Validity\n            Not Before: Jan  1 00:00:00 2024 GMT\n            Not After : Dec 31 23:59:59 2025 GMT\n" +
		"        Subject: O = Acme Corp, CN = " + host + ", emailAddress = " + mail + "\n" +
		"        Subject Public Key Info:\n            Public Key Algorithm: rsaEncryption\n                Public-Key: (1024 bit)\n                Modulus:\n" +
		strings.Join(modulus, "\n") + "\n                Exponent: 65537 (0x10001)\n        X509v3 extensions:\n" +
		"            X509v3 Subject Alternative Name: \n                DNS:" + host + ", DNS:" + alt + ", IP Address:" + ip + "\n" +
		"            X509v3 Subject Key Identifier: \n" + ski + "\n" +
		"    Signature Algorithm: sha256WithRSAEncryption\n    Signature Value:\n" + strings.Join(sig, "\n") + "\n"

	hexBlock := func(b []byte) []string { return certColonHex(b, 15, "    ") }
	d, p1, p2 := hexBlock(f.rsa.D.Bytes()), hexBlock(f.rsa.Primes[0].Bytes()), hexBlock(f.rsa.Primes[1].Bytes())
	rsaText := "Private-Key: (1024 bit, 2 primes)\nmodulus:\n" + strings.Join(hexBlock(f.rsa.N.Bytes()), "\n") + "\npublicExponent: 65537 (0x10001)\nprivateExponent:\n" +
		strings.Join(d, "\n") + "\nprime1:\n" + strings.Join(p1, "\n") + "\nprime2:\n" + strings.Join(p2, "\n") + "\n"
	ecdhKey, err := f.ec.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	ecD, ecQ := hexBlock(ecdhKey.Bytes()), hexBlock(ecdhKey.PublicKey().Bytes())
	ecText := "Private-Key: (256 bit)\npriv:\n" + strings.Join(ecD, "\n") + "\npub:\n" + strings.Join(ecQ, "\n") + "\nASN1 OID: prime256v1\nNIST CURVE: P-256\n"

	leaf := certBlock("CERTIFICATE", f.cert)
	sessionID, master := strings.ToUpper(hex.EncodeToString(keyBytes("session id", 32))), strings.ToUpper(hex.EncodeToString(keyBytes("master key", 48)))
	sClient := func(h, addr, cert, sid, mk string) string {
		return "CONNECTED(00000005)\ndepth=1 O = Acme Corp, CN = Acme Issuing CA 2\nverify return:1\ndepth=0 CN = " + h + "\nverify return:1\n---\n" +
			"Certificate chain\n 0 s:CN = " + h + "\n   i:O = Acme Corp, CN = Acme Issuing CA 2\n---\nServer certificate\n" + cert + "\nsubject=CN = " + h + "\n" +
			"issuer=O = Acme Corp, CN = Acme Issuing CA 2\n---\nSSL handshake has read 1432 bytes and written 393 bytes\nVerification: OK\n---\n" +
			"SSL-Session:\n    Protocol  : TLSv1.2\n    Cipher    : ECDHE-RSA-AES256-GCM-SHA384\n    Session-ID: " + sid + "\n    Master-Key: " + mk + "\n" +
			"    Start Time: 1700000000\n    Timeout   : 7200 (sec)\n    Verify return code: 0 (ok)\n---\nconnecting to " + addr + ":8200\n"
	}

	keytool := "Alias name: web\nEntry type: PrivateKeyEntry\nOwner: CN=" + host + ", O=Acme Corp\nIssuer: CN=Acme Issuing CA 2, O=Acme Corp\nSerial number: 4a1f\n" +
		"Valid from: Mon Jan 01 00:00:00 UTC 2024 until: Wed Dec 31 23:59:59 UTC 2025\nSignature algorithm name: SHA256withRSA\n"

	certRun(t, []certCase{
		{name: "openssl x509 -text: internal host names, address and email", text: x509Text, secrets: []string{host, alt, ip, mail}},
		{name: "openssl x509 -text: labels, dates and algorithms are kept", text: x509Text, keep: []string{
			"Version: 3 (0x2)", "Signature Algorithm: sha256WithRSAEncryption", "Not Before: Jan  1 00:00:00 2024 GMT", "Not After : Dec 31 23:59:59 2025 GMT",
			"Public-Key: (1024 bit)", "Exponent: 65537 (0x10001)", "X509v3 Subject Alternative Name:", "DNS:", "IP Address:", "Subject: ", "Issuer: "}},
		{name: "openssl x509 -text: modulus (the public key)", text: x509Text, secrets: certTrim(modulus), leak: testkit.Leak},
		// Debatable: the serial number and the key identifier point at this
		// one certificate, like a fingerprint.
		{name: "openssl x509 -text: serial number and key identifier", text: x509Text, secrets: append(certTrim(serial), strings.TrimSpace(ski)), leak: testkit.Leak},
		// Accepted leak: a name with no shape. Only a declared value catches it.
		{name: "openssl x509 -text: organisation name in Subject and Issuer", text: x509Text, secrets: []string{"Acme Corp", "Acme Issuing CA 2"}, leak: testkit.Leak},

		// The private numbers of a key, in hex with colons.
		{name: "openssl rsa -text: private exponent and primes", text: rsaText, secrets: certTrim(append(append(d, p1...), p2...)),
			keep: []string{"Private-Key: (1024 bit, 2 primes)", "publicExponent: 65537 (0x10001)", "prime1:"}, leak: testkit.Leak},
		{name: "openssl ec -text: private scalar", text: ecText, secrets: certTrim(ecD), keep: []string{"ASN1 OID: prime256v1", "NIST CURVE: P-256"}, leak: testkit.Leak},
		{name: "openssl ec -text: public point", text: ecText, secrets: certTrim(ecQ), leak: testkit.Leak},

		{name: "openssl s_client: certificate, host, address and master key", text: sClient(host, ip, leaf, sessionID, master),
			secrets: append(certLines(f.cert), host, ip, master),
			keep: []string{"Verify return code: 0 (ok)", "Protocol  : TLSv1.2", "Cipher    : ECDHE-RSA-AES256-GCM-SHA384", "Certificate chain", "Server certificate",
				"SSL handshake has read 1432 bytes", "Session-ID: ", "Master-Key: "}},
		// The session id is redacted as a token; with the master key it
		// names the session, so that is fine.
		{name: "openssl s_client: exact output", text: sClient(host, ip, leaf, sessionID, master), secrets: []string{master},
			want: sClient("[hostname]", "[ip]", "[certificate]", "[token]", "[apikey]")},

		{name: "keytool -list -v: owner host name", text: keytool, secrets: []string{host}, keep: []string{"Alias name: web", "Entry type: PrivateKeyEntry", "Signature algorithm name: SHA256withRSA", "Valid from: Mon Jan 01 00:00:00 UTC 2024"}},
	})
}
