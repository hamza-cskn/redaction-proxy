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
	fieldRE  = re(`^(?:[0-9]*|` + exprPath + `)(?:![rsa])?(?::[^\s"'{}]{0,8})?$`)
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
