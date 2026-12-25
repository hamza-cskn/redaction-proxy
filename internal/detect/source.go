package detect

import (
	"maps"
	"path"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
)

// Source files, read into code and what is no code: string literals,
// comments, regular expressions and the text between tags.
//
// A rule that takes a value for a secret by its key's name, or a name for a
// host's by its shape, takes code for one too: password: String?,
// time.Local. In a language whose strings need quotes a secret stands in a
// literal, a comment or text, so what such a rule finds between them is
// code (codeRules). Languages where a bare word is a string are not here: a
// shell's, YAML, .env, SQL (sqlcmd -U sa -P Test@12345).
//
// This is no parser. It knows what a literal, a comment and a bracket look
// like, and where a "/" starts a regular expression. Code taken for a
// literal costs a marker in it; a literal taken for code shows a secret. So
// in doubt it gives up on the file (lexer.bad) and every finding in it
// stays: at a literal that doesn't end, or brackets that don't pair, which
// is what reading literals and code the wrong way round leads to.

// span is a part of a text, [s, e).
type span struct{ s, e int }

// literal is a part of a file that is no code. An expression inside a
// string (`${name}`) is code, so such a string is several literals.
type literal struct {
	span
	in span // without what delimits it: quotes, the "*/" of a comment, the "${" before an expression
}

// source is a file that was read: what of it is no code, in order.
type source struct {
	lits  []literal
	names map[string]marker.Type // what a guess took in the code (name)
}

// after returns the index of the first literal that ends after i.
func (c *source) after(i int) int {
	return sort.Search(len(c.lits), func(n int) bool { return c.lits[n].e > i })
}

// code reports whether all of the text's [s, e) is code.
func (c *source) code(s, e int) bool {
	i := c.after(s)
	return i == len(c.lits) || c.lits[i].s >= e
}

// inLiteral reports whether the byte at i is part of a literal's content.
func (c *source) inLiteral(i int) bool {
	n := c.after(i)
	return n < len(c.lits) && c.lits[n].in.s <= i && i < c.lits[n].in.e
}

// starts reports whether a literal's content starts at i: a string of its own
// stands there, no word of a text. Without a source nothing does.
func (c *source) starts(i int) bool {
	if c == nil {
		return false
	}
	n := c.after(i)
	return n < len(c.lits) && c.lits[n].in.s == i
}

// codeRules know a secret by its key's name, by the words before it or by
// a shape many things have, and so take code for one: password: String?,
// time.Local. What they find in the code of a source file is code (fit). A
// rule that knows the form of the secret itself (ghp_…, a private key, a
// JWT) is not here, nor is the one for a URL's password: what they find is
// a secret wherever it stands.
var codeRules = words(
	"assignment env-pair xml-element api-key-header authorization-header cookie-header",
	"redis-password netrc-password mysql-password-flag sshpass-password sql-identified-by url-password-again",
	"internal-hostname email phone",
)

// inCode reports whether what rule finds in the code of a source file is code:
// one of codeRules, or of gitleaks' that go by a service's name.
func inCode(rule string) bool { return codeRules[rule] || serviceRules()[rule] }

// guessed reports whether rule goes by what stands around a value or by its
// shape alone. A person's address is no guess: code has none of that shape.
func guessed(rule string) bool { return inCode(rule) && rule != "email" && rule != "phone" }

// name notes v, which a guess took in the code, if it reads as a name. What
// doesn't is noted nowhere: a random value may be a secret that a language's
// macro, or a mistake of the lexer's, has put into the code.
func (c *source) name(v string, t marker.Type) {
	if !textLike(v) {
		return
	}
	if c.names == nil {
		c.names = map[string]marker.Type{}
	}
	c.names[v] = t
}

// numberNames are the words by which code says that a number in it is what a rule
// takes it for by its digits. Three in a hundred numbers of 13 to 19 digits have those
// of a card, and a table of constants is full of numbers.
var numberNames = map[string]map[string]bool{
	"card":   words("card cards cardno cardnumber creditcard debitcard visa mastercard amex pan cc cvc cvv luhn kart carte karte kreditkarte tarjeta"),
	"iban":   words("iban ibans bank"),
	"us-ssn": words("ssn ssns social"),
}

// saidNear reports whether one of names stands before the number f, or right behind
// it: const testCards = [4111…, {number: 4111…, cvc: 123}.
func saidNear(text string, f Finding, names map[string]bool) bool {
	near := text[max(0, f.Start-lineWindow):min(len(text), f.End+lineWindow/8)]
	return slices.ContainsFunc(splitIdent(near), func(w string) bool { return names[w] })
}

// fit fits the findings of the rules that take code for a secret (inCode) in
// the file, whose content is text, to its literals. A number in its code is no
// card's, but where a word there says so.
func (c *source) fit(text string, fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		names := numberNames[f.Rule]
		switch {
		case inCode(f.Rule) && f.line == nil: // a line comes from a literal
			out = append(out, c.fitOne(text, f)...)
		case names == nil || !c.code(f.Start, f.End) || saidNear(text, f, names):
			out = append(out, f)
		}
	}
	return out
}

// numberRE is a number that can be a password: it needs no quotes in code.
var numberRE = re(`^[0-9][0-9_]{4,}[0-9]$`)

func (c *source) fitOne(text string, f Finding) []Finding {
	var in []span // the parts of f in the contents of literals
	first := c.after(f.Start)
	if first < len(c.lits) && f.Start < c.lits[first].s && c.lits[first].s < f.End {
		f.End = c.valueEnd(text, f.Start, f.End)
	}
	for _, l := range c.lits[first:] {
		if l.s >= f.End {
			break
		}
		if s, e := max(l.in.s, f.Start), min(l.in.e, f.End); s < e {
			in = append(in, span{s, e})
		}
	}
	if len(in) == 0 { // all of it is code
		if f.Rule != "phone" && numberRE.MatchString(text[f.Start:f.End]) {
			return []Finding{f}
		}
		if guessed(f.Rule) {
			c.name(text[f.Start:f.End], f.Type)
		}
		return nil
	}
	// It starts with a literal, for the code before one is none of it (x+"…",
	// u8"…"), and ends with one: not every rule knows every quote (`Bearer …`).
	f.Start, f.End = in[0].s, in[len(in)-1].e
	out := []Finding{f}
	if l := c.lits[c.after(in[len(in)-1].s)]; len(in) > 1 || l.opens(text) {
		out = parts(text, f, in)
	}
	return slices.DeleteFunc(out, func(g Finding) bool { return !alone(g.Rule, g.Type, unmasked(text[g.Start:g.End])) })
}

// valueEnd returns where the value that starts at s, in the code, ends: at e, where
// the rule says so, or before that. A rule for any text runs on to the next blank,
// and in a minified file that is far. An expression ends at what separates it from
// the next one, or closes a bracket in front of it, and a string behind that is
// none of the value: a[a.ALWAYS_AUTH=3]="ALWAYS_AUTH".
func (c *source) valueEnd(text string, s, e int) int {
	depth := 0
	for i, n := s, c.after(s); i < e; i++ {
		if n < len(c.lits) && i == c.lits[n].s {
			i = c.lits[n].e - 1
			n++
			continue
		}
		switch text[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 {
				return i
			}
		case ',', ';':
			if depth == 0 {
				return i
			}
		}
	}
	return e
}

// opens reports whether an expression follows l in its string.
func (l literal) opens(text string) bool {
	return l.in.e < l.e && strings.IndexByte("{(", text[l.e-1]) >= 0
}

// parts returns what is left of f when the expressions between in, its parts
// in a string, are cut out as a marker is. A password can be words, so every
// part of one stays, but " and " or "abc-" is in all of the code: a part that
// reads as text is hidden in its place only.
func parts(text string, f Finding, in []span) []Finding {
	if f.Type == marker.Password && keyRules[f.Rule] {
		var out []Finding
		for _, p := range in {
			f.Start, f.End, f.weak = p.s, p.e, textLike(text[p.s:p.e])
			out = append(out, f)
		}
		return out
	}
	var exprs [][2]int
	for i := range in[1:] {
		exprs = append(exprs, [2]int{in[i].e, in[i+1].s})
	}
	return clipExempt(text, []Finding{f}, exprs)
}

// cookieValueRE is a cookie with a value, and not one that Printf puts in.
var cookieValueRE = re(`=(?:[^\s;%]|%[0-9A-Fa-f]{2})`)

// alone reports whether v, what a string holds of a value that rule found,
// is one without the code next to it. The rule judged the two together, and
// before an expression often stands no more than the name of what it gives,
// which is in all of the code: "key:#{id}", `session=${token}`.
func alone(rule string, t marker.Type, v string) bool {
	switch rule {
	case "assignment", "env-pair", "xml-element":
		return plausibleValue("", v, true, t)
	case "api-key-header", "authorization-header":
		return len(v) >= 8
	case "cookie-header":
		return cookieValueRE.MatchString(v)
	case "email": // scopes_@Model.Value: what is left is "scopes_"
		return standin.IsEmail(v)
	}
	return true
}

// NamesIn adds to names what the code of the file has of the known values
// that nothing but a guess speaks for, where one stands as a name of its own, and to
// words those of the others that are a word (CodeWord), in every mode.
func (e *Engine) NamesIn(name, text string, names map[string]marker.Type, words map[string]bool) {
	if e.paranoid {
		e.certainNames(name, text, words)
	}
	src, hits := e.namesAt(name, text, func(en *store.Entry) bool { return en.Guess && !e.paranoid || CodeWord(en.Value) })
	for _, h := range hits {
		if h.en.Guess && !e.paranoid {
			src.name(h.en.Value, h.en.Type)
		} else {
			words[h.en.Value] = true
		}
	}
	if src != nil {
		maps.Copy(names, src.names)
	}
}

// WordsInCode returns where the code of the file, which the sandbox wrote, has a known
// value that is a word as a name, by its marker's ID. The user declared none of them.
func (e *Engine) WordsInCode(name, text string) map[int]string {
	_, hits := e.namesAt(name, text, func(en *store.Entry) bool { return !en.ByUser() && en.Everywhere == 0 && CodeWord(en.Value) })
	at := map[int]string{}
	for _, h := range hits {
		at[h.s] = h.en.ID
	}
	return at
}

// codeHit is a known value in the code of a source file.
type codeHit struct {
	span
	en *store.Entry
}

// namesAt returns the known values that ok says and that stand in the code of the file as
// a name of their own.
func (e *Engine) namesAt(name, text string, ok func(*store.Entry) bool) (*source, []codeHit) {
	k := e.knownValues()
	if languageOf(name) == nil || k.empty() {
		return nil, nil
	}
	var hits []codeHit
	k.each(text, func(en *store.Entry, p knownPat, end int) {
		s := end - p.n
		own := (s == 0 || !isWordByte(text[s-1]) || !isWordByte(text[s])) &&
			(end == len(text) || !isWordByte(text[end-1]) || !isWordByte(text[end]))
		if p.kind == kindRaw && own && ok(en) {
			hits = append(hits, codeHit{span{s, end}, en})
		}
	})
	if len(hits) == 0 {
		return nil, nil
	}
	src := readSource(name, text)
	if src == nil {
		return nil, nil
	}
	return src, slices.DeleteFunc(hits, func(h codeHit) bool { return !src.code(h.s, h.e) })
}

// readSource reads text, the content of the file name. It returns nil when
// the name says no language it knows, or the text is not understood.
func readSource(name, text string) *source {
	lang := languageOf(name)
	if lang == nil {
		if kinds := islandsOf(name); kinds != nil {
			l := &lexer{text: text}
			l.islands(kinds)
			return &source{lits: l.lits}
		}
		return nil
	}
	l := &lexer{text: text, lang: lang}
	if strings.HasPrefix(text, "#!") && !strings.HasPrefix(text, "#![") { // for the shell; #![…] is Rust's
		l.toLineEnd()
		l.lit(0, 0, 0)
	}
	if lang.start != nil {
		lang.start(l)
	} else {
		l.read(0)
	}
	if l.bad || len(l.open) > 0 && !lang.loose {
		return nil
	}
	return &source{lits: l.lits}
}

// language says what the literals and comments of a language look like. A
// hook reads what the table can't say.
type language struct {
	comments string // what starts one: "/" for // and /* */, "#" for a line's
	nests    bool   // /* /* */ */
	quotes   string // what opens a string literal
	long     string // those of quotes that open a long one when tripled: """
	rawLong  bool   // a long one knows no escapes
	raw      string // those of quotes that know no escapes at all: Go's `
	lines    string // those of quotes whose literal may hold line breaks
	expr     string // what opens an expression in a string: ${
	noExpr   string // quotes of literals without expressions all the same
	loose    bool   // brackets need not pair: the branches of C's #if
	formats  bool   // an expression in a string may end in a format: f"{x:>8}"
	// before are the words that a value follows, no operator: a "/" after
	// one opens a regular expression.
	before map[string]bool
	hook   func(l *lexer, c byte) bool // reads what starts at i, or returns false
	start  func(l *lexer)              // reads the whole text
	// islands are the kinds of code in what start reads as text.
	islands []island
}

var (
	jsWords = words("return typeof instanceof in of new delete void throw case do else await yield default extends")
	rbWords = words("if unless while until and or not return when in then else elsif do case begin ensure rescue puts yield")

	java    = &language{comments: "/", quotes: `"'`, long: `"`}
	golang  = &language{comments: "/", quotes: "\"'`", raw: "`", lines: "`"}
	cFamily = &language{comments: "/", quotes: `"'`, loose: true, hook: (*lexer).cFamily}
	cSharp  = &language{comments: "/", quotes: `"'`, loose: true, formats: true, hook: (*lexer).cSharp}
	kotlin  = &language{comments: "/", nests: true, quotes: "\"'`", long: `"`, rawLong: true, expr: "${", noExpr: "'`"}
	scala   = &language{comments: "/", nests: true, quotes: "\"'`", long: `"`, rawLong: true, noExpr: "'`", hook: (*lexer).scala}
	swift   = &language{comments: "/", nests: true, quotes: `"`, long: `"`, expr: `\(`, hook: (*lexer).swift}
	dart    = &language{comments: "/", nests: true, quotes: `"'`, long: `"'`, expr: "${", hook: (*lexer).dart}
	groovy  = &language{comments: "/", quotes: `"'`, long: `"'`, expr: "${", noExpr: "'", before: jsWords, hook: (*lexer).groovy}
	rust    = &language{comments: "/", nests: true, quotes: `"'`, lines: `"`, hook: (*lexer).rust}
	python  = &language{comments: "#", quotes: `"'`, long: `"'`, formats: true, hook: (*lexer).python}
	ruby    = &language{comments: "#", quotes: "\"'`", lines: "\"'`", expr: "#{", noExpr: "'", before: rbWords, hook: (*lexer).ruby}
	elixir  = &language{comments: "#", quotes: `"'`, long: `"'`, lines: `"'`, expr: "#{", hook: (*lexer).elixir}
	php     = &language{comments: "/#", quotes: "\"'`", lines: "\"'`", expr: "{$", noExpr: "'", hook: (*lexer).php, start: (*lexer).startPHP}
	graphQL = &language{comments: "#", quotes: `"`, long: `"`}
	// JavaScript has tags in it (JSX) in any file, TypeScript in .tsx
	// alone: elsewhere <T> is a type.
	javaScript = &language{comments: "/", quotes: "\"'`", lines: "`", expr: "${", noExpr: `"'`, before: jsWords, hook: (*lexer).javaScriptTags, start: (*lexer).startScript}
	typeScript = &language{comments: "/", quotes: "\"'`", lines: "`", expr: "${", noExpr: `"'`, before: jsWords, hook: (*lexer).javaScript, start: (*lexer).startScript}
	// A component: its scripts are code, and all else is text, Vue's with
	// expressions in it.
	component = &language{start: (*lexer).component}
	vue       = &language{start: (*lexer).component, islands: embedded["vue"]}
)

// languages are the languages by a file's extension, languageFiles those by
// its whole name: a file named "go" is a script.
var languages = map[string]*language{
	"go": golang, "java": java, "graphql": graphQL, "graphqls": graphQL, "gql": graphQL,
	"c": cFamily, "h": cFamily, "cc": cFamily, "cpp": cFamily, "cxx": cFamily, "hh": cFamily, "hpp": cFamily, "hxx": cFamily,
	"cs": cSharp, "kt": kotlin, "kts": kotlin, "scala": scala, "swift": swift, "dart": dart, "groovy": groovy, "gradle": groovy,
	"rs": rust, "py": python, "pyi": python, "ex": elixir, "exs": elixir, "php": php,
	"rb": ruby, "rake": ruby, "gemspec": ruby, "podspec": ruby, "jbuilder": ruby,
	"js": javaScript, "mjs": javaScript, "cjs": javaScript, "jsx": javaScript, "tsx": javaScript,
	"ts": typeScript, "mts": typeScript, "cts": typeScript, "vue": vue, "svelte": component,
}

var languageFiles = map[string]*language{
	"Rakefile": ruby, "Gemfile": ruby, "Guardfile": ruby, "Vagrantfile": ruby, "Podfile": ruby, "config.ru": ruby,
	"Jenkinsfile": groovy,
}

// languageOf returns the language that a file's name says, nil for one
// that isn't known here.
func languageOf(name string) *language {
	base := path.Base(name)
	if l := languageFiles[base]; l != nil {
		return l
	}
	ext := strings.ToLower(strings.TrimPrefix(path.Ext(base), "."))
	switch before := strings.TrimPrefix(path.Ext(strings.TrimSuffix(base, path.Ext(base))), "."); {
	case ext == "php" && before == "blade": // a template: text with expressions in it
		return nil
	case ext == "ex" && configs[before]: // an example, no Elixir: database.yml.ex
		return nil
	}
	return languages[ext]
}

var configs = words("yml yaml json toml ini conf cfg cnf env properties xml txt sh sql")

// lexer reads one text.
type lexer struct {
	text   string
	lang   *language
	i      int
	lits   []literal
	open   []bracket
	base   int  // how many of open stand outside of the expression being read
	nested int  // how many expressions and tags are around i
	bad    bool // the text is not understood

	// The token before i.
	prev    byte // its last byte, 0 at the start: a quote's for a literal
	word    span // the last word
	operand bool // it ends an operand: a "/" after it divides
	docs    []heredoc
}

// bracket is one that is open. After the end of a head comes no operator: of
// a ( after if or while, of a block's {.
type bracket struct {
	c    byte
	head bool
}

var pairs = map[byte]byte{'(': ')', '[': ']', '{': '}', '<': '>'}

func (l *lexer) peek(n int) byte {
	if l.i+n < len(l.text) {
		return l.text[l.i+n]
	}
	return 0
}

func (l *lexer) at(s string) bool { return strings.HasPrefix(l.text[l.i:], s) }

// lit adds the text from s up to i to what is no code. All but its first
// open bytes and its last end ones are its content.
func (l *lexer) lit(s, open, end int) {
	if s < l.i {
		l.lits = append(l.lits, literal{span{s, l.i}, span{s + open, l.i - end}})
	}
}

// to moves to the next sub, or behind it. Without one the text is not
// understood.
func (l *lexer) to(sub string, behind bool) {
	j := strings.Index(l.text[l.i:], sub)
	if j < 0 {
		l.i, l.bad = len(l.text), true
		return
	}
	if l.i += j; behind {
		l.i += len(sub)
	}
}

// toLineEnd moves to the end of the line.
func (l *lexer) toLineEnd() {
	if j := strings.IndexByte(l.text[l.i:], '\n'); j >= 0 {
		l.i += j
	} else {
		l.i = len(l.text)
	}
}

// lineStart reports whether nothing but spaces stands before i on its line.
func (l *lexer) lineStart() bool {
	for i := l.i - 1; i >= 0 && l.text[i] != '\n'; i-- {
		if !isSpace(l.text[i]) {
			return false
		}
	}
	return true
}

func isNameByte(c byte) bool { return isAlnum(c) || c == '_' || c == '$' || c >= utf8.RuneSelf }

// lastWord returns the token before i if it is a word.
func (l *lexer) lastWord() string {
	if isNameByte(l.prev) {
		return l.text[l.word.s:l.word.e]
	}
	return ""
}

// adjacent returns the word that ends right before i, as the prefix of a
// literal does: r"…".
func (l *lexer) adjacent() string {
	if l.word.e == l.i {
		return l.text[l.word.s:l.word.e]
	}
	return ""
}

// skip takes n bytes for an operator.
func (l *lexer) skip(n int) bool {
	l.i += n
	l.prev, l.operand = l.text[l.i-1], false
	return true
}

// read reads code up to the bracket end, which closes one before the
// expression, and behind it, or with 0 up to the end of the text. It returns
// false where a format follows the expression, at its ":".
func (l *lexer) read(end byte) bool {
	base := l.base
	l.base = len(l.open)
	defer func() { l.base = base }()
	l.prev, l.operand = 0, false
	for l.i < len(l.text) && !l.bad {
		c := l.text[l.i]
		if c == ' ' || c == '\t' || c == '\r' {
			l.i++
			continue
		}
		if l.lang.hook != nil && l.lang.hook(l, c) {
			continue
		}
		switch {
		case c == '\n':
			l.i++
		case c == '/' && (l.peek(1) == '/' || l.peek(1) == '*') && strings.IndexByte(l.lang.comments, c) >= 0,
			c == '#' && strings.IndexByte(l.lang.comments, c) >= 0:
			l.comment()
		case isNameByte(c):
			l.name()
		case strings.IndexByte(l.lang.quotes, c) >= 0:
			l.quoted(l.i, c, l.lang.expr)
		case c == '(' || c == '[' || c == '{':
			l.push(c, false)
		case c == ')' || c == ']' || c == '}':
			if l.pop(c, end) {
				return true
			}
		case c == ':' && end != 0 && l.lang.formats && len(l.open) == l.base:
			return false
		default:
			l.skip(1)
		}
	}
	l.bad = l.bad || end != 0
	return true
}

func (l *lexer) push(c byte, head bool) {
	l.open = append(l.open, bracket{c, head})
	l.skip(1)
}

// pop reads a closing bracket, and reports whether it is end, that of the
// expression being read.
func (l *lexer) pop(c, end byte) bool {
	l.skip(1)
	if len(l.open) == l.base {
		if c == end {
			return true
		}
		l.bad = !l.lang.loose || end != 0
		return false
	}
	b := l.open[len(l.open)-1]
	if pairs[b.c] != c && !l.lang.loose {
		l.bad = true
	}
	l.open = l.open[:len(l.open)-1]
	l.operand = !b.head
	return false
}

// name reads a name, a keyword or a number.
func (l *lexer) name() {
	s := l.i
	number := isDigit(l.text[s])
	for l.i < len(l.text) && (isNameByte(l.text[l.i]) || number && l.text[l.i] == '.' && isDigit(l.peek(1))) {
		l.i++
	}
	l.word = span{s, l.i}
	l.operand = l.prev == '.' || !l.lang.before[l.text[s:l.i]]
	l.prev = l.text[l.i-1]
}

// comment reads one. What stands before it goes on after it.
func (l *lexer) comment() {
	s := l.i
	if l.text[l.i] == '#' || l.peek(1) == '/' {
		l.toLineEnd()
		l.lit(s, 0, 0)
		return
	}
	l.i += 2
	for depth := 1; depth > 0 && !l.bad; {
		from := l.i
		l.to("*/", true)
		if j := strings.Index(l.text[from:l.i], "/*"); j >= 0 && l.lang.nests && !l.bad {
			l.i = from + j + 2
			depth++
			continue
		}
		depth--
	}
	l.lit(s, 2, 2)
}

// quoting says how to read a literal.
type quoting struct {
	esc    bool   // a backslash takes the next character with it
	double bool   // the quote twice is the quote and not the end: C#'s @""
	lines  bool   // it may hold line breaks
	pairs  bool   // the brackets that delimit it may stand in it in pairs: %w[a [b]]
	expr   string // what opens an expression in it
	braces int    // it opens with so many braces, as f"{x}" does; with one more of them it doesn't
}

// quoted reads the literal that the quote c opens at i, by the language's
// table; its prefix starts at s.
func (l *lexer) quoted(s int, c byte, expr string) {
	q := quoting{esc: strings.IndexByte(l.lang.raw, c) < 0, lines: strings.IndexByte(l.lang.lines, c) >= 0, expr: expr}
	if strings.IndexByte(l.lang.noExpr, c) >= 0 {
		q.expr = ""
	}
	quote := string(c)
	if long := strings.Repeat(quote, 3); strings.IndexByte(l.lang.long, c) >= 0 && l.at(long) {
		quote, q.lines, q.esc = long, true, !l.lang.rawLong
	}
	l.literal(s, quote, quote, q)
	for l.lang.rawLong && len(quote) == 3 && l.peek(0) == c && !l.bad {
		l.i++ // """a""""
		l.lits[len(l.lits)-1].e++
		l.lits[len(l.lits)-1].in.e++
	}
}

// literal reads one from open, at i, to end; its prefix starts at s.
func (l *lexer) literal(s int, open, end string, q quoting) {
	l.i += len(open)
	in := l.i // where the content starts
	for depth := 0; l.i < len(l.text) && !l.bad; {
		c := l.text[l.i]
		switch {
		case c == end[0] && l.at(end):
			l.i += len(end)
			if q.double && l.at(end) {
				l.i += len(end)
			} else if depth > 0 {
				depth--
			} else {
				l.lit(s, in-s, len(end))
				l.prev, l.operand = '"', true
				return
			}
		case q.pairs && c == open[len(open)-1]:
			l.i++
			depth++
		case q.expr != "" && c == q.expr[0] && l.at(q.expr):
			s, in = l.expression(s, in, len(q.expr))
		case q.braces > 0 && c == '{':
			n := 1
			for l.peek(n) == '{' {
				n++
			}
			switch {
			case q.braces == 1 && n > 1:
				l.i += 2
			case n < q.braces:
				l.i += n
			default:
				l.i += n - q.braces
				s, in = l.expression(s, in, q.braces)
			}
		case c == '\\' && q.esc:
			if l.i += 2; l.i < len(l.text) && l.text[l.i] == '\n' && l.text[l.i-1] == '\r' {
				l.i++
			} else if q.braces > 0 && l.text[min(l.i, len(l.text))-1] == '{' {
				l.i-- // Python's f"\{x}": no escape
			}
		case c == '\n' && !q.lines:
			l.bad = true
		default:
			l.i++
		}
	}
	l.bad = true
}

// maxNested bounds how deep expressions in strings and tags in tags are
// read: the text is anybody's.
const maxNested = 200

// inner reads the code of an expression in a string or between tags, as
// read does.
func (l *lexer) inner(end byte) bool {
	if l.nested++; l.nested > maxNested {
		l.bad = true
		return true
	}
	defer func() { l.nested-- }()
	return l.read(end)
}

// expression reads the one that n bytes at i open in the literal that has
// started at s, with its content at in. It returns the two for what follows
// it of the literal, which starts at the bracket that ends the expression.
func (l *lexer) expression(s, in, n int) (int, int) {
	end := byte('}')
	switch l.text[l.i+n-1] {
	case '(':
		end = ')'
	case '$':
		n-- // PHP's {$name}: the $ is the name's
	}
	l.i += n
	l.lit(s, in-s, n)
	if l.inner(end) {
		return max(l.i-1, 0), l.i
	}
	// A format is text, maybe with expressions of its own: {x:>{width}}.
	for s, in = l.i, l.i; l.i < len(l.text) && !l.bad; {
		switch l.text[l.i] {
		case '{':
			s, in = l.expression(s, in, 1)
		case '}':
			l.i++
			return s, in
		default:
			l.i++
		}
	}
	l.bad = true
	return s, in
}

// regexp reads JavaScript's regular expression at i.
func (l *lexer) regexp() {
	class := false
	for s := l.i; ; {
		l.i++
		switch c := l.peek(0); {
		case c == '\\':
			l.i++
		case c == '[':
			class = true
		case c == ']':
			class = false
		case c == '/' && !class:
			l.i++
			l.lit(s, 1, 1)
			l.prev, l.operand = '"', true
			return
		case c == '\n', l.i >= len(l.text):
			l.bad = true
			return
		}
	}
}

// javaScript reads what depends on whether a value may start at i: there a
// "/" starts a regular expression, and elsewhere it divides.
func (l *lexer) javaScript(c byte) bool {
	switch {
	case c == '/' && !l.operand && l.peek(1) != '/' && l.peek(1) != '*':
		l.regexp()
	case c == '(':
		l.push(c, jsHeads[l.lastWord()])
	case c == '{':
		l.push(c, l.jsBlock())
	case (c == '+' || c == '-') && l.peek(1) == c: // before its operand or after it
		l.i += 2
	case c == '!' && l.operand && l.peek(1) != '=' && !isSpace(l.text[l.i-1]): // TypeScript's name!
		l.i++
	default:
		return false
	}
	return true
}

var jsHeads = words("if while for with")

// jsBlock reports whether a { at i opens a block or a body and no value.
func (l *lexer) jsBlock() bool {
	if w := l.lastWord(); w != "" {
		return !jsWords[w] || w == "else" || w == "do"
	}
	return strings.IndexByte("\x00;{})]>", l.prev) >= 0 // > ends => and a type
}

// javaScriptTags is javaScript with JSX in it.
func (l *lexer) javaScriptTags(c byte) bool {
	switch {
	case c != '<':
		return l.javaScript(c)
	case l.operand: // less than, or a shift
		return l.skip(l.count(c))
	case l.tagAt():
		l.tag()
		return true
	}
	return false
}

// tagAt reports whether the < at i opens a tag, and no parameters of a type: <T,>(x: T) => x.
// Those of a function's type, set: <T>(id: string, x: T) => void, look like one, but
// nothing closes it.
func (l *lexer) tagAt() bool {
	head := l.text[l.i:min(l.i+128, len(l.text))]
	if m := funcTypeRE.FindStringSubmatch(head); m != nil {
		return strings.Contains(l.text[l.i:], "</"+m[1])
	}
	return tagRE.MatchString(head) && !typeParamRE.MatchString(head)
}

var (
	tagRE       = re(`^<(?:[A-Za-z_$]|>)`)
	typeParamRE = re(`^<[A-Za-z0-9_$]+(?:,| extends | = )`)
	funcTypeRE  = re(`^<([A-Za-z0-9_$]+)>\(`)
)

// tag reads the element whose tag opens at i, with all that is in it.
func (l *lexer) tag() {
	if l.nested++; l.nested > maxNested {
		l.bad = true
	}
	defer func() {
		l.nested--
		l.prev, l.operand = '"', true
	}()
	for l.i++; !l.bad; {
		switch c := l.peek(0); {
		case c == '{':
			l.i++
			l.inner('}')
		case c == '"' || c == '\'': // an attribute's value, without escapes
			s := l.i
			l.i++
			l.to(string(c), true)
			l.lit(s, 1, 1)
		case c == '/' && l.peek(1) == '>':
			l.i += 2
			return
		case c == '>':
			l.i++
			l.children()
			return
		case c == '<': // the type of its attributes: <List<Item> of={items}>
			l.types()
		case c == '/' && (l.peek(1) == '/' || l.peek(1) == '*'):
			l.comment()
		case isNameByte(c) || isSpace(c) || c != 0 && strings.IndexByte("=.:-", c) >= 0:
			l.i++
		default:
			l.bad = true
		}
	}
}

// types reads the ones between < and >, from i on.
func (l *lexer) types() {
	for depth := 0; l.i < len(l.text) && !l.bad; {
		switch c := l.text[l.i]; {
		case c == '"' || c == '\'':
			l.quoted(l.i, c, "")
			continue
		case c == '<':
			depth++
		case c == '>' && l.text[l.i-1] != '=': // no =>
			depth--
		}
		if l.i++; depth == 0 {
			return
		}
	}
	l.bad = true
}

// children reads what stands in an element, up to its closing tag and
// behind it. What is no tag and no expression is text.
func (l *lexer) children() {
	for !l.bad {
		s := l.i
		j := strings.IndexAny(l.text[l.i:], "<{")
		if j < 0 {
			l.bad = true
			return
		}
		l.i += j
		l.lit(s, 0, 0)
		switch {
		case l.text[l.i] == '{':
			l.i++
			l.inner('}')
		case l.peek(1) == '/':
			l.to(">", true)
			return
		default:
			l.tag()
		}
	}
}

// startScript: a file that starts with a tag is another language's, such
// as Qt's translations in .ts files.
func (l *lexer) startScript() {
	l.bad = strings.HasPrefix(strings.TrimLeft(l.text, " \t\r\n"), "<")
	l.read(0)
}

var (
	scriptRE    = re(`(?i)<script\b(?:[^>"']|"[^"]*"|'[^']*')*>`)
	scriptEndRE = re(`(?i)</script\b`)
)

// component reads a Vue or Svelte file: the scripts in it.
func (l *lexer) component() {
	for !l.bad {
		s := l.i
		m := scriptRE.FindStringIndex(l.text[l.i:])
		if m == nil {
			l.islands(l.lang.islands)
			return
		}
		tag := l.text[l.i+m[0] : l.i+m[1]]
		page := &lexer{text: l.text[:l.i+m[1]], i: s}
		page.islands(l.lang.islands)
		l.i += m[1]
		l.lits = append(l.lits, page.lits...)
		end := scriptEndRE.FindStringIndex(l.text[l.i:])
		if end == nil {
			l.bad = true
			return
		}
		script := &lexer{text: l.text[:l.i+end[0]], lang: typeScript, i: l.i}
		if strings.Contains(tag, `"tsx"`) || strings.Contains(tag, `"jsx"`) {
			script.lang = javaScript
		}
		script.read(0)
		l.i, l.bad = l.i+end[0], script.bad || len(script.open) > 0
		l.lits = append(l.lits, script.lits...)
	}
}

// cFamily reads C++'s R"x(…)x" and 1'000, and the lines of the preprocessor
// that are text.
func (l *lexer) cFamily(c byte) bool {
	s, w := l.i, l.adjacent()
	switch {
	case c == '/' && l.peek(1) == '/',
		c == '#' && l.lineStart() && cTextLineRE.MatchString(l.text[l.i:min(l.i+32, len(l.text))]):
		for l.toLineEnd(); l.i < len(l.text) && strings.HasSuffix(strings.TrimSuffix(l.text[s:l.i], "\r"), `\`); l.toLineEnd() {
			l.i++ // it goes on in the next line
		}
		l.lit(s, 0, 0)
	case c == '\'' && w != "" && isDigit(w[0]) && isNameByte(l.peek(1)):
		s = l.word.s
		l.i++
		l.name()
		l.word.s = s
	case c == '"' && cRawPrefix[w]:
		n := strings.IndexByte(l.text[l.i:min(l.i+18, len(l.text))], '(')
		if n < 0 {
			l.bad = true
			return true
		}
		l.literal(l.word.s, l.text[l.i:l.i+n+1], ")"+l.text[l.i+1:l.i+n]+`"`, quoting{lines: true})
	default:
		return false
	}
	return true
}

var (
	cTextLineRE = re(`^#[ \t]*(?:error|warning)\b`)
	cRawPrefix  = words("R LR uR UR u8R")
)

// cSharp reads C#'s other literals: @"" without escapes, $"" with
// expressions, and those between three quotes or more, whose expressions
// open with as many braces as there are dollars.
func (l *lexer) cSharp(c byte) bool {
	s := l.i
	if c == '#' && l.lineStart() {
		l.toLineEnd() // #region Don't touch
		l.lit(s, 0, 0)
		return true
	}
	for l.peek(0) == '$' || l.peek(0) == '@' {
		l.i++
	}
	quotes := 0
	for l.peek(quotes) == '"' {
		quotes++
	}
	prefix := l.text[s:l.i]
	dollars, verbatim := strings.Count(prefix, "$"), strings.Contains(prefix, "@")
	switch {
	case quotes == 0:
		if l.i == s {
			return false
		}
		l.i = s + 1 // @class, a name
	case quotes >= 3 && !verbatim:
		quote := l.text[l.i : l.i+quotes]
		l.literal(s, quote, quote, quoting{lines: true, braces: dollars})
	default:
		l.literal(s, `"`, `"`, quoting{esc: !verbatim, double: verbatim, lines: verbatim, braces: min(dollars, 1)})
	}
	return true
}

// character reads a ' that opens a character, 'a', or a name: a lifetime in
// Rust or a symbol in Scala, 'a.
func (l *lexer) character(s int) bool {
	_, n := utf8.DecodeRuneInString(l.text[l.i+1:])
	if l.peek(1) == '\\' || l.peek(1+n) == '\'' {
		l.literal(s, "'", "'", quoting{esc: true})
	} else {
		l.skip(1)
	}
	return true
}

// rust reads its characters, and strings with a prefix: b"", r"" and r#""#.
func (l *lexer) rust(c byte) bool {
	s, w := l.i, l.adjacent()
	if w == "b" || w == "c" || rustRaw[w] {
		s = l.word.s
	}
	switch {
	case c == '\'':
		return l.character(s)
	case c == '"' && rustRaw[w]:
		l.literal(s, `"`, `"`, quoting{lines: true})
	case c == '"':
		l.quoted(s, c, "")
	case c == '#' && rustRaw[w]:
		n := l.count('#')
		if l.peek(n) != '"' { // r#type, a name
			return l.skip(n)
		}
		l.literal(s, l.text[l.i:l.i+n+1], `"`+l.text[l.i:l.i+n], quoting{lines: true})
	default:
		return false
	}
	return true
}

var rustRaw = words("r br cr")

// count returns how often c stands at i.
func (l *lexer) count(c byte) int {
	n := 0
	for l.peek(n) == c {
		n++
	}
	return n
}

// scala: a string with a name before it has expressions: s"${x}".
func (l *lexer) scala(c byte) bool {
	switch {
	case c == '\'':
		return l.character(l.i)
	case c == '"' && l.adjacent() != "":
		l.quoted(l.word.s, c, "${")
		return true
	}
	return false
}

// swift reads literals between #: #"\(no expression)"#.
func (l *lexer) swift(c byte) bool {
	if c != '#' {
		return false
	}
	n := l.count(c)
	marks := l.text[l.i : l.i+n]
	open := marks + `"`
	if l.at(marks + `"""`) {
		open = marks + `"""`
	}
	switch {
	case l.at(open):
		l.literal(l.i, open, open[n:]+marks, quoting{lines: len(open) == n+3, expr: `\` + marks + "("})
	case l.at(marks + "/"):
		l.literal(l.i, marks+"/", "/"+marks, quoting{lines: true})
	default:
		l.skip(n) // #if
	}
	return true
}

// dart: a string with an r before it knows no escapes and no expressions.
func (l *lexer) dart(c byte) bool {
	if c != '"' && c != '\'' || l.adjacent() != "r" {
		return false
	}
	quote := string(c)
	if long := strings.Repeat(quote, 3); l.at(long) {
		quote = long
	}
	l.literal(l.word.s, quote, quote, quoting{lines: len(quote) == 3})
	return true
}

// groovy: a string may stand between slashes, /…/ and $/…/$.
func (l *lexer) groovy(c byte) bool {
	switch {
	case c == '/' && !l.operand && l.peek(1) != '/' && l.peek(1) != '*':
		l.literal(l.i, "/", "/", quoting{esc: true, expr: "${"})
	case c == '$' && !l.operand && l.peek(1) == '/':
		l.literal(l.i, "$/", "/$", quoting{lines: true, expr: "${"})
	default:
		return false
	}
	return true
}

// python reads a string with its prefix. r"" is read as any other: its \"
// doesn't end it either.
func (l *lexer) python(c byte) bool {
	if c != '"' && c != '\'' {
		return false
	}
	s, q := l.i, quoting{esc: true}
	if w := strings.ToLower(l.adjacent()); w != "" && len(w) <= 2 && strings.Trim(w, "rbuft") == "" {
		s = l.word.s
		if strings.ContainsAny(w, "ft") {
			q.braces = 1
		}
	}
	quote := string(c)
	if long := strings.Repeat(quote, 3); l.at(long) {
		quote, q.lines = long, true
	}
	l.literal(s, quote, quote, q)
	return true
}

// elixir reads characters, ?", and sigils, ~r/…/. One with a capital has no
// expressions in it.
func (l *lexer) elixir(c byte) bool {
	s := l.i
	switch {
	case c == '?' && l.adjacent() != "": // valid?(x)
		l.i++
	case c == '?':
		if l.i++; l.peek(0) == '\\' {
			l.i++
		}
		_, n := utf8.DecodeRuneInString(l.text[l.i:])
		l.i += n
		l.lit(s, 1, 0)
	case c == '~':
		m := sigilRE.FindStringSubmatch(l.text[l.i:min(l.i+32, len(l.text))])
		if m == nil {
			return false
		}
		end := m[2]
		if p, ok := pairs[end[0]]; ok {
			end = string(p)
		}
		q := quoting{esc: true, lines: true}
		if m[1] >= "a" {
			q.expr = "#{"
		}
		l.literal(s, m[0], end, q)
	default:
		return false
	}
	return true
}

var sigilRE = re(`^~([a-z]|[A-Z][A-Z0-9]*)("""|'''|[/|"'(\[{<])`)

// startPHP: a file is text up to its first <?php.
func (l *lexer) startPHP() {
	l.phpText()
	l.read(0)
}

// phpText reads the text from i, or from a ?> at i, up to the next <?php or
// <?= and behind it.
func (l *lexer) phpText() {
	s := l.i
	l.prev, l.operand = ';', false
	for {
		j := strings.Index(l.text[l.i:], "<?")
		if j < 0 {
			l.i = len(l.text)
			break
		}
		l.i += j + 2
		if l.at("php") || l.at("=") {
			break
		}
	}
	l.lit(s, 0, 0)
}

func (l *lexer) php(c byte) bool {
	s := l.i
	switch {
	case c == '?' && l.peek(1) == '>':
		l.phpText()
	case c == '#' && l.peek(1) == '[': // an attribute
		l.skip(1)
	case c == '#', c == '/' && l.peek(1) == '/':
		l.toLineEnd()
		if j := strings.Index(l.text[s:l.i], "?>"); j >= 0 {
			l.i = s + j
		}
		l.lit(s, 0, 0)
	case c == '<' && l.at("<<<"):
		m := phpDocRE.FindStringSubmatch(l.text[l.i:min(l.i+128, len(l.text))])
		if m == nil {
			return false
		}
		l.i += len(m[0])
		l.document(heredoc{id: m[1], indented: true, rest: true})
		l.lit(s, len(m[0]), len(m[1]))
		l.prev, l.operand = '"', true
	default:
		return false
	}
	return true
}

var phpDocRE = re(`^<<<[ \t]*["']?([A-Za-z_][A-Za-z0-9_]*)["']?\r?\n`)

// heredoc is a string of whole lines, up to the one that holds id.
type heredoc struct {
	id       string
	indented bool // spaces may stand before id
	rest     bool // code may stand after it: PHP's
}

// document moves behind the end of the heredoc whose lines start at i. All
// of it is no code: its expressions aren't read.
func (l *lexer) document(d heredoc) {
	for l.i < len(l.text) {
		s := l.i
		l.toLineEnd()
		line := strings.TrimSuffix(l.text[s:l.i], "\r")
		if d.indented {
			line = strings.TrimLeft(line, " \t")
		}
		if line == d.id {
			return
		}
		if d.rest && strings.HasPrefix(line, d.id) && !isNameByte(line[len(d.id)]) {
			l.i -= len(l.text[s:l.i]) - strings.Index(l.text[s:l.i], d.id) - len(d.id)
			return
		}
		l.i = min(l.i+1, len(l.text))
	}
	l.bad = true
}

// ruby reads its many literals. Where a "/", a "%" or a "<<" may be an
// operator too, the space around it decides, as it does in Ruby.
func (l *lexer) ruby(c byte) bool {
	s := l.i
	switch {
	case c == '\n':
		l.i++
		l.prev, l.operand = ';', false
		for ; len(l.docs) > 0 && !l.bad; l.docs = l.docs[1:] {
			s = l.i
			l.document(l.docs[0])
			l.lit(s, 0, len(l.docs[0].id))
		}
	case c == '=' && l.at("=begin") && (s == 0 || l.text[s-1] == '\n'):
		l.to("\n=end", true)
		l.toLineEnd()
		l.lit(s, 0, 0)
	case c == '_' && rubyEndRE.MatchString(l.text[s:min(s+9, len(l.text))]) && (s == 0 || l.text[s-1] == '\n'):
		l.i = len(l.text)
		l.lit(s, 0, 0)
	case (l.prev == '.' || l.lastWord() == "def") && strings.IndexByte("+-*/%<>=!~^&|`", c) >= 0: // def /(other)
		l.i++
		l.prev, l.operand = 'a', true
	case (c == '?' || c == '!') && l.adjacent() != "" && !isDigit(l.adjacent()[0]) && l.peek(1) != '=': // empty?
		l.i++
		l.word.e, l.operand = l.i, true
	case c == '?' && !l.operand && !isSpace(l.peek(1)): // ?a
		if l.i++; l.peek(0) == '\\' {
			l.i++
		}
		l.i = min(l.i+1, len(l.text))
		l.lit(s, 1, 0)
		l.prev, l.operand = '"', true
	case c == '$' && l.peek(1) != 0 && !isNameByte(l.peek(1)): // $', the text behind the last match
		l.i += 2
		l.prev, l.operand = '"', true
	case c == ':' && l.peek(1) == ':':
		l.skip(2)
		l.prev = '.'
	case c == ':':
		m := symbolRE.FindString(l.text[s:min(s+256, len(l.text))])
		if m == "" {
			return false
		}
		l.i += len(m)
		l.prev, l.operand = '"', true
	case l.operand && !l.command():
		return false
	case c == '/':
		l.literal(s, "/", "/", quoting{esc: true, lines: true, expr: "#{"})
	case c == '%':
		return l.percent()
	case c == '<' && l.peek(1) == '%': // <%= a template of a program
		l.bad = true
	case c == '<' && l.peek(1) == '<':
		m := heredocRE.FindStringSubmatch(l.text[s:min(s+128, len(l.text))])
		if m == nil {
			return false
		}
		l.i += len(m[0])
		l.docs = append(l.docs, heredoc{id: m[2] + m[3] + m[4], indented: m[1] != ""})
		l.lit(s, 0, 0)
		l.prev, l.operand = '"', true
	default:
		return false
	}
	return true
}

var (
	rubyEndRE = re(`^__END__\r?(?:\n|$)`)
	symbolRE  = re(`^:(?:[A-Za-z_][A-Za-z0-9_]*[?!=]?|\[\]=?|[+\-*/%<>=!~^&|]+)`)
	heredocRE = re("^<<([~-]?)(?:\"([^\"\r\n]+)\"|'([^'\r\n]+)'|([A-Z_][A-Za-z0-9_]*))")
)

// command reports whether what starts at i may be the argument of a method
// without brackets, puts /x/ or assert_match %r{x}: a space stands before
// it, and none after its first character.
func (l *lexer) command() bool {
	w := l.lastWord()
	return w != "" && (w[0] == '_' || w[0] >= 'a' && w[0] <= 'z') && isSpace(l.text[l.i-1]) && !isSpace(l.peek(1)) && l.peek(1) != '='
}

// percent reads a literal such as %w[a b], %(a) or %r{a}.
func (l *lexer) percent() bool {
	n, kind := 1, byte('Q')
	if k := l.peek(1); k != 0 && strings.IndexByte("wWiIqQrxs", k) >= 0 {
		n, kind = 2, k
	}
	d := l.peek(n)
	if d == 0 || isNameByte(d) || isSpace(d) || n == 1 && d == '=' {
		return false
	}
	q := quoting{esc: true, lines: true}
	end, ok := pairs[d]
	if q.pairs = ok; !ok {
		end = d
	}
	if strings.IndexByte("QWIrx", kind) >= 0 {
		q.expr = "#{"
	}
	l.literal(l.i, l.text[l.i:l.i+n+1], string(end), q)
	return true
}
