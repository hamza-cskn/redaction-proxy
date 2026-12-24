package detect

import "strings"

// Templates in the password position of an address: what the program, a
// shell or a chart puts the password in place of. One holds no secret, and
// as a known value it was redacted wherever the code names the variable.

const (
	// exprName is a name in an expression: letters, maybe with a number in
	// it and one behind it. What looks random is none.
	exprName = `[A-Za-z_]+(?:[0-9]{1,4}[A-Za-z_]+)?[0-9]{0,4}`
	// exprPath is a variable, a field of it, or an element under a key:
	// process.env.DB_PASS, .Values.db.password, config[:password],
	// ENV['DB_PASS'].
	exprPath = `[.@$]?` + exprName + `(?:(?:[!?]?\.|::|->)` + exprName + `|\[(?::?` + exprName + `|'` + exprName + `'|"` + exprName + `"|[0-9]{1,3})\])*!?`
	// exprArg is what a call may take: a path, or the name of an
	// environment variable (os.getenv("DB_PASS")).
	exprArg = `(?:` + exprPath + `|["'][A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+["'])?`
)

var (
	// exprRE matches an expression that names a value and holds none. A
	// string in another place may be the password, and so may a default
	// behind "||", "|" or ":-".
	exprRE = re(`^` + exprPath + `(?:\(` + exprArg + `\))?$`)
	// fieldRE matches a field to format: {}, {0}, {port:d}, {password!r}.
	fieldRE = re(`^(?:[0-9]*|` + exprPath + `)(?:![rsa])?(?::[^\s"'{}]{0,8})?$`)
	// orSaidRE matches a variable with what a shell and compose say when nothing sets it:
	// ${POSTGRES_PASSWORD:?Variable not set}.
	orSaidRE = re("^([A-Za-z_][A-Za-z0-9_]*):?\\?[^\"'`]*$")
	printfRE = re(`^%(?:\[[0-9]\])?[sdvq]$`)
	// templateOpenRE matches what opens a template: in full, or the "$" of
	// a bare $NAME.
	templateOpenRE = re(`\$\{\{|\{\{|[$#]\{|[$\\]\(|%\(|\{|\$[A-Za-z_]`)
)

// templateForms are the ways to write a template. With alone, one that is
// all of the password holds none. A password may look like the others, and
// the legacy proxy's tests hold them to be one: they are a template only
// where the rest of the address has another of the same kind, as in
// $USER:$PASS@$HOST and https://bot:{}@host/{repo}.git.
var templateForms = []struct {
	open, close string
	alone       bool
}{
	{"${{", "}}", true}, {"{{", "}}", false}, {"${", "}", true}, {"#{", "}", false}, {"{", "}", true},
	{"$(", ")", false}, {`\(`, ")", false}, {"%(", ")s", true}, {"$", "", false},
}

// addressRest returns the rest of the address at the start of text, which
// begins behind its password.
func addressRest(text string) string {
	text = text[:min(len(text), maxUserinfo)]
	if i := strings.IndexAny(text, " \t\r\n\"'`<>"); i >= 0 {
		return text[:i]
	}
	return text
}

// namesValue reports whether in, the inside of a template, is an expression
// that names a value and holds none. One long word has to read as text:
// random letters can be a password in braces.
func namesValue(in string) bool {
	return exprRE.MatchString(in) && (len(in) < 12 || strings.ContainsAny(in, "_.:([") || textLike(in))
}

// variable reports whether pw, the password of an address, is a template
// and nothing else. around is the rest of the address.
func variable(pw, around string) bool {
	if printfRE.MatchString(pw) {
		return true
	}
	for _, f := range templateForms {
		in, ok := strings.CutPrefix(pw, f.open)
		if ok {
			in, ok = strings.CutSuffix(in, f.close)
		}
		if !ok {
			continue
		}
		in = strings.TrimSuffix(strings.Trim(in, " \t"), ":-") // ${GH_TOKEN:-}: the default is empty
		if m := orSaidRE.FindStringSubmatch(in); m != nil && f.open == "${" {
			in = m[1]
		}
		if named := namesValue(in); named && f.alone || !named && !(f.open == "{" && fieldRE.MatchString(in)) {
			return named
		}
		for _, o := range templateOpenRE.FindAllString(around, -1) {
			if o == f.open || f.open == "$" && len(o) == 2 && o[0] == '$' && isAlnum(o[1]) || o == "$_" && f.open == "$" {
				return true
			}
		}
		return false
	}
	return false
}

var (
	// verbRE matches a field of a format from its % on: %s, %02d, %[1]v, %1$s,
	// %(name)s. In an address %2d is a "-" instead.
	verbRE = re(`^%(?:\[[0-9]+\]|\([A-Za-z0-9_]+\)|[0-9]\$|0[0-9]{1,2})?l{0,2}[sdvquixXtcfgrT]`)
	// endVariableRE matches a variable that ends a text: $USER, %USERNAME%.
	endVariableRE = re(`\$[A-Za-z_][A-Za-z0-9_]*$|%[A-Za-z_][A-Za-z0-9_]*%$`)
	// mailboxRE matches a mailbox and the start of a tag at the end of a text:
	// the letters to jane+1@acme.com and to jane+2@acme.com go to the same
	// person. $ID+ is no mailbox.
	mailboxRE = re(`(?:^|[^$A-Za-z0-9._%+\-])[A-Za-z0-9._%\-]+\+[A-Za-z0-9._%+\-]*$`)
)

// maxField is how much is read before a name for the field that it ends.
const maxField = 48

// fieldIn returns where the field of a format or the variable starts that
// ends in the name text[s:e], or -1: a program makes that name, as in user%d
// and $USER, and without the field it makes another, or go vet stops the build.
// The name begins where the pattern of a rule does, which can be at the last
// letter of the field.
func fieldIn(text string, s, e int) int {
	from := max(0, s-maxField)
	for i := from; i < e; i++ {
		if text[i] != '%' {
			continue
		}
		f := verbRE.FindString(text[i:e])
		if n := i + len(f); f != "" && n > s && (n == e || !isAlnum(text[n])) {
			return i
		}
	}
	if m := endVariableRE.FindStringIndex(text[from:e]); m != nil && from+m[1] > s {
		return from + m[0]
	}
	return -1
}
