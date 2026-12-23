package detect

import (
	"strings"

	"redactproxy/internal/marker"
)

// A secret's name and its value are often two members of one object:
// {"name": "DB_PASSWORD", "value": "…"}, as JSON, YAML, Terraform, a language's
// literal or an element's attributes write it. Or the object stands under the
// name: "adminPassword": {"value": "…"}. Both say what DB_PASSWORD = "…" says,
// and the value is judged as that one's. The borders of the object count, however
// much stands between the two (a long description, objects inside): the value in the
// next one is another name's.

// memberBits holds what the two members are called, in lower case and without
// "_" and "-", each with a bit of its own: the name's below valueBits.
var memberBits = func() map[string]uint64 {
	bits := map[string]uint64{}
	for i, w := range strings.Fields("name key id field variable param parameter parameterkey option optionname property setting header label envname varname keyname") {
		bits[w] = 1 << i
	}
	for i, w := range strings.Fields("value val default defaultvalue content parametervalue stringvalue") {
		bits[w] = valueBits << i
	}
	return bits
}()

const valueBits = 1 << 32

const (
	maxOpen  = 1 << 16 // how many objects may be open: more are no settings
	maxSkip  = 64      // how many brackets without an end one that closes may skip
	maxSaid  = 128     // how much of a longer name is judged: its end says what it is
	maxOffer = 1 << 10 // how much of a tag is read for what offers a choice
)

// namedValue is a value and the secret's name that a pair gives it.
type namedValue struct {
	name  string
	under bool // the name is what the object stands under
	key   int  // where the name of the member starts that holds it
	colon bool // what stands behind that
	at    int  // where it starts, or its quote
	bare  int  // what it is without quotes
	tag   bool // in an element's attribute
}

// Without quotes a value is an expression in most languages, a word in YAML's
// {name: DB_PASSWORD, value: hunter22}, and the rest of a line of its own.
const (
	bareExpression = iota
	bareWord
	bareLine
)

// pairObject is an object that is still open.
type pairObject struct {
	open   byte   // its bracket, or 0: lines of one indent, as in YAML
	indent int    // of the line with the bracket, or of the lines
	start  int    // in the text
	key    string // the secret's name that it stands under
	name   string // the secret's name that a member says
	nameAt int
	seen   uint64 // its members so far
	values []namedValue

	// For Logins: the members that hold a part of one, what the object stands under
	// and whether that is another service's (isOther), and the last name in it, which an
	// object further in stands under.
	logins []loginMember
	called span
	asked  bool
	other  bool
	last   span
}

// pairReader goes over a text once and keeps the objects that are open.
type pairReader struct {
	text  string
	json  bool   // a document of JSON, whose lines and spaces say nothing
	diff  bool   // git's, whose lines start with a sign
	line  int    // where the line starts
	pos   int    // of the bracket that ends an object
	word  int    // where the last name without quotes ends
	plain [3]int // up to where each of the three quotes ends no string
	open  []pairObject
	under string // the secret's name before the ":" that ends the line above
	out   []namedValue

	logins *loginReader // to read those and no named values, or nil
}

// pairSigns are the bytes that a pairReader stops at.
var pairSigns = func() (stop [256]bool) {
	for _, c := range []byte("\"'`{[(<}])>:=\n") {
		stop[c] = true
	}
	return stop
}()

// pairsOf returns the values that text gives a secret's name in a pair.
func pairsOf(text string, json bool) []namedValue {
	r := pairReader{text: text, json: json, diff: isDiff(text)}
	r.read()
	return r.out
}

func (r *pairReader) read() {
	text, json := r.text, r.json
	i, indent := 0, 0
	if !json {
		i, indent = r.startLine(0)
	}
	for i < len(text) {
		switch c := text[i]; {
		case !pairSigns[c]:
			i++
		case r.logins != nil && r.logins.skip(i) > i:
			i = r.logins.skip(i)
		case c == '\n':
			i++
			if !json {
				i, indent = r.startLine(i)
			}
		case c == '"', c == '\'', c == '`':
			i = r.str(i)
		case c == ':', c == '=':
			i = r.member(i)
		case c == '{', c == '[', c == '(', c == '<' && isAlnum(byteAt(text, i+1)):
			if len(r.open) == maxOpen {
				r.endAll()
			}
			o := pairObject{open: c, indent: indent, start: i, key: r.keyOf(i)}
			if r.logins != nil {
				o.called = r.calledBefore(i)
			}
			r.open = append(r.open, o)
			i++
		default:
			r.pos = i
			r.shut(c)
			i++
		}
	}
	r.endAll()
}

// startLine reads how the line at i starts, which may be a comment, and ends
// the objects that it is no part of. It returns where its text starts, and its
// indent.
func (r *pairReader) startLine(i int) (start, indent int) {
	t := r.text
	above := r.line
	r.line = i
	s := i
	if r.diff && s < len(t) && (t[s] == '+' || t[s] == '-') {
		s++
	}
	signs := " \t#;/"
	if r.logins != nil {
		signs = " \t"
	}
	for s < len(t) && strings.IndexByte(signs, t[s]) >= 0 {
		s++
	}
	if s == len(t) || t[s] == '\n' || t[s] == '\r' {
		return s, 0
	}
	if r.logins != nil {
		if end := r.logins.comment(t, s); end > s {
			return end, 0
		}
	}
	indent = s - i
	if strings.IndexByte("}])>", t[s]) >= 0 {
		for n := len(r.open); n > 0 && r.open[n-1].open == 0 && r.open[n-1].indent >= indent; n-- {
			r.end()
		}
		return s, indent
	}
	item := indent // where the last "- " stands, or the line's text
	dash := false
	for t[s] == '-' && isHSpace(byteAt(t, s+1)) {
		dash, item = true, s-i
		if s = skipHSpace(t, s+1); s == len(t) {
			return s, indent
		}
	}
	section := !dash && t[s] == '[' || strings.HasPrefix(t[s:], "---")
	if dash && r.logins != nil && listedSettingRE.MatchString(t[s:]) {
		dash, item = false, s-i // the list is the object
	}
	for n := len(r.open); n > 0; n-- {
		// A bracket that this line is not further in than was none: a sign in
		// a sentence. One that says a name or a value is an object, and a text in
		// it can start at the left.
		if o := &r.open[n-1]; o.open != 0 && (o.indent < indent || o.seen != 0 || o.key != "" || r.logins != nil && r.logins.strict) || o.open == 0 && (o.indent < item || o.indent == item && !section) {
			break
		} else if o.open == 0 && o.indent > item && !dash && o.name != "" && o.nameAt >= above && (n == 1 || r.open[n-2].indent < item) {
			o.indent = item // right below the name, and level with nothing: moved by mistake
			break
		}
		r.end()
	}
	if n := len(r.open); n == 0 || r.open[n-1].open == 0 && r.open[n-1].indent < s-i {
		o := pairObject{indent: s - i, start: s}
		if !dash {
			o.key = r.under
		}
		if n := len(r.open); section {
			o.called = span{s, restOfLine(t, s)}
		} else if n > 0 {
			o.called = r.open[n-1].last
		}
		r.open = append(r.open, o)
	}
	r.under = ""
	return s, indent
}

// str returns where the string that starts at i ends, or where the object
// starts that it holds: curl -d '{"name": …}'.
func (r *pairReader) str(i int) int {
	t := r.text
	plain := &r.plain[strings.IndexByte("\"'`", t[i])]
	if i < *plain {
		return r.noString(i)
	}
	inTag := i > 0 && t[i-1] == '=' && len(r.open) > 0 && r.open[len(r.open)-1].open == '<'
	for j := i + 1; j < len(t); j++ {
		switch t[j] {
		case '\\':
			j++
		case '\n':
			if inTag { // an attribute may have more lines
				continue
			}
			*plain = j
			return r.noString(i)
		case t[i]:
			if s := skipHSpace(t, i+1); !r.json && r.logins == nil && t[i] != '"' && strings.IndexByte("{[<", t[s]) >= 0 {
				return s
			}
			return j + 1
		}
	}
	*plain = len(t)
	return r.noString(i)
}

// noString returns where the text goes on behind the quote at i that starts no
// string: an apostrophe, a string of more lines, or Rails' <!-- '"` -->. The
// quotes right behind it start none either, and are read this once.
func (r *pairReader) noString(i int) int {
	for i++; i < len(r.text) && strings.IndexByte("\"'`", r.text[i]) >= 0; {
		i++
	}
	return i
}

// wrapsRE is a function that returns its string as it is, for a type's sake. Of
// others the string is a file's name, a variable's or a text's: file("key.pub").
var wrapsRE = re(`(?i)(?:string|str|ptr|some|sensitive|::from|\.to|\.of)$`)

// member reads the member whose ":" or "=" stands at i. It returns where to go
// on.
func (r *pairReader) member(i int) int {
	t := r.text
	v := i + 1
	switch op := byteAt(t, v); {
	case i > 0 && strings.IndexByte("=!<>~", t[i-1]) >= 0, t[i] == op: // a comparison, a scope
		return v
	case t[i] == '=' && op == '>', t[i] == ':' && op == '=':
		v++
	}
	if len(r.open) == 0 {
		return v
	}
	o := &r.open[len(r.open)-1]
	ks, ke := keyBefore(t, i)
	v = skipHSpace(t, v)
	switch o.open {
	case 0: // what the line starts with
		if d := ks - r.line - o.indent; d != 0 && (d != 1 || t[ks-1] != '"' && t[ks-1] != '\'') &&
			!(r.logins != nil && t[i] == '=' && ks-r.line < maxBeforeSet && setRE.MatchString(t[r.line:ks])) {
			return v
		}
		if (v == len(t) || t[v] == '\n' || t[v] == '\r') && secretKey(t[ks:ke]) {
			r.under = t[ks:ke]
		}
	case '<': // no attribute that a framework binds to an expression: :value="…"
		if !isSpace(t[ks-1]) && (t[ks-1] != ':' || !isAlnum(t[ks-2])) {
			return v
		}
	default:
		for v < len(t) && isSpace(t[v]) {
			v++
		}
	}
	if r.logins != nil {
		o.seen |= valueBits // a bracket that has a member is one
		o.last = span{ks, ke}
		r.login(o, ks, ke, v)
		return v
	}
	bit := memberBit(t[ks:ke])
	if strings.IndexByte("\"'`", t[ke]) >= 0 && (ks == 0 || t[ks-1] != t[ke]) { // a text that ends so: "No value"
		bit = 0
	}
	if bit == 0 || v == len(t) {
		return v
	}
	if o.seen&bit != 0 { // the next object, with nothing between them
		r.emit(o)
		o.name, o.key, o.values, o.seen = "", "", nil, 0
	}
	o.seen |= bit
	in := v // in a call that only wraps it: aws.String("DB_PASSWORD")
	for in < min(len(t), v+maxSaid) && (isKeyByte(t[in]) || t[in] == ':') {
		in++
	}
	if byteAt(t, in) == '(' && in+1 < len(t) && wrapsRE.MatchString(t[v:in]) {
		in++
	} else {
		in = v
	}
	if bit < valueBits {
		if n := r.said(in); o.name == "" && (secretKey(n) || headerRE.MatchString(n)) {
			o.name, o.nameAt = n, ks
		}
	} else {
		n := namedValue{key: ks, colon: t[i] == ':', at: in}
		if o.open == 0 && in == v {
			n.bare = bareLine
		} else if o.open == '{' && t[i] == ':' && in == v {
			n.bare = bareWord
		}
		o.values = append(o.values, n)
	}
	return v
}

// memberBit returns the bit of the member called k, 0 for one that is no part
// of a pair.
func memberBit(k string) uint64 {
	var b [16]byte
	n := 0
	for i := 0; i < len(k); i++ {
		if k[i] == '_' || k[i] == '-' {
			continue
		}
		if n == len(b) {
			return 0
		}
		b[n] = k[i]
		if 'A' <= k[i] && k[i] <= 'Z' {
			b[n] |= 0x20
		}
		n++
	}
	return memberBits[string(b[:n])]
}

// saysValue reports whether text has a member that a pair calls its value.
func saysValue(text string) bool {
	for i := range len(text) {
		if c := text[i]; c == ':' || c == '=' {
			if s, e := keyBefore(text, i); memberBit(text[s:e]) >= valueBits {
				return true
			}
		}
	}
	return false
}

// said returns the name that stands at v, bare or in quotes. Of a path, which can be
// long, it is the last part: "/prod/db_password". A long sentence is none.
func (r *pairReader) said(v int) string {
	t := r.text
	if v >= r.word { // else it is in the last one, and ends with it: name:name:name
		r.word = v
		for r.word < len(t) && (isKeyByte(t[r.word]) || (t[r.word] == '/' || t[r.word] == ':') && isKeyByte(byteAt(t, r.word+1))) {
			r.word++
		}
	}
	if v < r.word {
		return lastPart(t[v:r.word])
	}
	if strings.IndexByte("\"'`", t[v]) < 0 {
		return ""
	}
	e := strings.IndexAny(t[v+1:], t[v:v+1]+"\n")
	if e < 0 || t[v+1+e] == '\n' {
		return ""
	}
	s := t[v+1 : v+1+e]
	if strings.Contains(s, "://") || e > maxSaid && strings.Contains(s, " ") {
		return ""
	}
	return strings.TrimSpace(lastPart(s))
}

// lastPart returns the name at the end of the path s.
func lastPart(s string) string {
	s = s[max(0, len(s)-maxSaid):]
	return s[strings.LastIndexByte(s, '/')+1:]
}

// keyBefore returns the span of the key whose ":" or "=" stands at i.
func keyBefore(t string, i int) (s, e int) {
	e = i
	for e > 0 && isHSpace(t[e-1]) {
		e--
	}
	if e > 0 && strings.IndexByte("\"'`?", t[e-1]) >= 0 {
		e--
	}
	s = e
	for s > 0 && isKeyByte(t[s-1]) {
		s--
	}
	return s, e
}

// keyOf returns the secret's name that the object at i stands under, or "":
// "password": {, Terraform's variable "db_password" {, password: str = Field(.
func (r *pairReader) keyOf(i int) string {
	t := r.text
	if t[i] != '{' && t[i] != '(' {
		return ""
	}
	if n := len(r.open); n > 0 && t[i] == '{' { // the value of a pair in one of its own
		if o := &r.open[n-1]; len(o.values) > 0 && o.values[len(o.values)-1].at == i {
			return o.name
		}
	}
	e := i
	for t[i] == '(' && e > 0 && isKeyByte(t[e-1]) { // over the function's name
		e--
	}
	if t[i] == '(' && e == i {
		return ""
	}
	for e > 0 && isHSpace(t[e-1]) {
		e--
	}
	switch {
	case e > 1 && t[e-2:e] == "=>", e > 1 && t[e-2:e] == ":=":
		e -= 2
	case e > 0 && (t[e-1] == ':' || t[e-1] == '='):
		e--
	case e > 0 && t[i] == '{' && (t[e-1] == '"' || t[e-1] == '\''):
	default:
		return ""
	}
	s, e := keyBefore(t, e)
	if s > 0 && t[i] == '(' && !secretKey(t[s:e]) { // over its type
		if c := strings.LastIndexAny(t[max(r.line, s-64):s], ":,("); c >= 0 && t[max(r.line, s-64)+c] == ':' {
			s, e = keyBefore(t, max(r.line, s-64)+c)
		}
	}
	if !secretKey(t[s:e]) {
		return ""
	}
	return t[s:e]
}

// shut ends the object that the bracket c closes, and what is still open in
// it.
func (r *pairReader) shut(c byte) {
	open := map[byte]byte{'}': '{', ']': '[', ')': '(', '>': '<'}[c]
	for n := len(r.open) - 1; n >= 0 && n >= len(r.open)-maxSkip && r.open[n].open != 0; n-- {
		if r.open[n].open == open {
			for len(r.open) > n {
				r.end()
			}
			return
		}
		if c == '>' {
			return
		}
	}
}

// end ends the last object.
func (r *pairReader) end() {
	if r.logins != nil {
		r.pairLogins(&r.open[len(r.open)-1])
	} else {
		r.emit(&r.open[len(r.open)-1])
	}
	r.open = r.open[:len(r.open)-1]
}

func (r *pairReader) endAll() {
	for len(r.open) > 0 {
		r.end()
	}
}

func (r *pairReader) emit(o *pairObject) {
	name := o.name
	if name == "" {
		name = o.key
	}
	if name == "" || len(o.values) == 0 || o.open == '<' && choiceRE.MatchString(r.text[o.start:min(len(r.text), max(o.start, r.pos), o.start+maxOffer)]) {
		return
	}
	for _, v := range o.values {
		v.name, v.under, v.tag = name, o.name == "", o.open == '<'
		r.out = append(r.out, v)
	}
}

// pairedSecrets finds the secrets of text that have their name in a pair. inSource says
// that it is a source file's.
func pairedSecrets(text string, inSource bool) []Finding {
	if inSource {
		return pairedIn(text, &source{})
	}
	return pairedIn(text, nil)
}

// pairedIn is pairedSecrets for the text of a source file, src, or with nil of none.
func pairedIn(text string, src *source) []Finding {
	var out []Finding
	run, inSource := 0, src != nil
	lines := newLineReader(text, src)
	for _, p := range pairsOf(text, false) {
		if ls, bare := lines.read(p.key, p.at, p.colon, p.bare == bareLine); len(ls) > 0 && secretKey(p.name) {
			is := setting(bare)
			if inSource {
				is = formValue
			}
			if v := lines.onOneLine(ls); p.says(v) && labelSays(p.name, v) {
				if fs := lines.judge(p.name, ls, is, Finding{Rule: "env-pair", prio: 70}); fs != nil {
					out = append(out, fs...)
					continue
				}
			}
		}
		group, s, e := assigned(text, p.at, &run)
		if text[p.at] == '`' {
			if n := strings.IndexByte(text[p.at+1:], '`'); n > 0 {
				group, s, e = 2, p.at+1, p.at+1+n
			}
		}
		if group == 4 {
			switch {
			case p.bare == bareExpression || inSource:
				continue
			case p.bare == bareWord:
				s, e = bareValue(text, s, e, ",;")
				for v := text[s:e]; strings.HasSuffix(v, "}") && strings.Count(v, "}") > strings.Count(v, "{"); v = text[s:e] {
					e-- // the object's own, which a long line starts too far away
				}
			default:
				e = restOfLine(text, s)
			}
		} else if group != 0 && p.bare == bareLine && !inSource && isAlnum(byteAt(text, e+1)) { // 'it's4817'
			if end := restOfLine(text, p.at) - 1; end > e && text[end] == text[p.at] {
				e = end
			}
		}
		if s == e || !p.says(text[s:e]) || !labelSays(p.name, text[s:e]) {
			continue
		}
		var t marker.Type
		var ok bool
		n := 0
		switch {
		case !secretKey(p.name):
			n, t, ok = headerValue(p.name, text[s:e])
		case inSource:
			t, ok = formValue(p.name, text[s:e])
		default:
			v := unmasked(text[s:e])
			t, ok = typeOf(p.name, v)
			ok = ok && !longText(v) && keyedValueOK(p.name, v, group != 4, t) &&
				!(p.tag && t != marker.Password && textLike(v) && !strings.ContainsAny(v, "0123456789")) // a form shows it
		}
		if ok {
			out = append(out, Finding{Start: s + n, End: e, Type: t, Rule: "env-pair", prio: 70})
		}
	}
	return out
}

// restOfLine returns where a value without quotes ends that starts at s and has
// the rest of its line, up to a comment.
func restOfLine(text string, s int) int {
	line := text[s:min(len(text), s+maxValueLine)]
	if e := strings.IndexAny(line, "\r\n"); e >= 0 {
		line = line[:e]
	}
	if e := strings.Index(line, " #"); e >= 0 {
		line = line[:e]
	}
	return s + len(strings.TrimRight(line, " \t"))
}

// placeRE is where a secret is kept, not one: FLY_API_TOKEN = {provider = "op",
// value = "fly/credential"}.
var placeRE = re(`^[A-Za-z_\-]+(?:/[A-Za-z_\-]+)+$`)

// says reports whether value can be what the pair's name says, and is neither
// the name once more nor a place. A password of a member "name" may look like
// one: correct/horse.
func (p namedValue) says(value string) bool {
	t, _ := keyType(p.name)
	return !sameWords(p.name, value) && (t == marker.Password && !p.under || !placeRE.MatchString(value) || !textLike(value))
}

// labelSays reports whether it can be so outside a document of data. There a
// name of more words is what a form shows, and so is its value unless it is
// random or a password with a digit: {name: 'Basic Auth', value: 'basicAuth'}.
func labelSays(name, value string) bool {
	t, _ := keyType(name)
	return !strings.Contains(name, " ") || Random(value) || t == marker.Password && strings.ContainsAny(value, "0123456789")
}
