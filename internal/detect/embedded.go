package detect

import (
	"path"
	"regexp"
	"strings"
)

// A page or a template is text with code in it: a script, Razor's @code { … }
// and @Model.Name, <% … %>, {{ … }} and the attributes that Vue, Angular and
// Alpine take for an expression. In that code as in any other TimeZoneInfo.Local
// is no host, and :credentials="credentials" names a variable.
//
// The rest is text, and so is all that isn't understood here: there every
// finding stays. A string in the code is text too.

// island is code in a text.
type island struct {
	// start matches what stands before the code, and in its group the code
	// itself, where nothing else tells its end.
	start *regexp.Regexp
	end   string // what stands behind it. "}" and ")" close the bracket before it
	lang  *language
	is    func(start, code string) bool // or nil: whether it is code after all
}

var (
	// An expression of a template engine: names, operators and strings.
	templateCode = &language{quotes: `"'`, loose: true}
	vueCode      = &language{comments: "/", quotes: "\"'`", expr: "${", noExpr: `"'`, loose: true}
	rubyTag      = looseCopy(ruby)
	elixirTag    = looseCopy(elixir)
	scriptTag    = looseCopy(typeScript)
	javaTag      = looseCopy(java)

	script     = island{start: scriptRE, end: "</script", lang: looseScript, is: isScript}
	moustaches = []island{{start: re(`\{\{[{\-~]?`), end: "}}", lang: templateCode}, {start: re(`\{%[\-+]?`), end: "%}", lang: templateCode}}
	razor      = []island{
		{start: re(`(?:^|[^A-Za-z0-9@])@(?:code|functions)?[ \t\r\n]*\{`), end: "}", lang: cSharp, is: isRazor},
		{start: re(`(?:^|[^A-Za-z0-9@])@(?:(?:if|for|foreach|while|switch|using|lock)[ \t]*)?\(`), end: ")", lang: cSharp},
		{start: re(`(?:^|[^A-Za-z0-9@])@((?:using|inject|inherits|implements|namespace|model|attribute|layout)[ \t]+[A-Za-z_\[][^\r\n]*)`), lang: cSharp},
		{start: re(`[ \t\r\n]@(?:on|bind|key|ref)[A-Za-z0-9:\-]*="`), end: `"`, lang: cSharp},
		// @Model.Name, @T("…"): jane@acme.com and @@media are text.
		{start: re(`(?:^|[^A-Za-z0-9@])@(?:await[ \t]+)?([A-Za-z_][A-Za-z0-9_]*(?:\??\.[A-Za-z_][A-Za-z0-9_]*|\((?:[^()"\n]|"[^"\n]*")*\)|\[[^\]"\n]*\])*)`), lang: cSharp},
	}
	// :value="…", @click="…", v-if='…' of Vue, x-data="…" of Alpine,
	// wire:model="…" of Livewire, [value]="…", (click)="…" and *ngIf="…" of
	// Angular.
	bound = []island{
		{start: re(boundName + `"`), end: `"`, lang: vueCode},
		{start: re(boundName + `'`), end: `'`, lang: vueCode},
	}
)

const boundName = `[ \t\r\n](?:(?:v-|x-|wire:|[:@#])[A-Za-z\[][A-Za-z0-9_:.\-\[\]]*|\[[A-Za-z(][A-Za-z0-9_.\-()]*\]|\([A-Za-z][A-Za-z0-9_.\-:]*\)|\*[A-Za-z]+)=`

// looseScript is the code of a page's script, in which a template engine may
// have put its own.
var looseScript = looseCopy(typeScript)

// looseCopy is l for a piece of code that may leave a bracket open for the next.
func looseCopy(l *language) *language {
	c := *l
	c.loose, c.start = true, nil
	return &c
}

func tags(l *language) island { return island{start: re(`<%[=\-#!@]?`), end: "%>", lang: l} }

// embedded has the kinds of code in a file by its extension.
var embedded = func() map[string][]island {
	page := append(append([]island{script}, moustaches...), bound...)
	m := map[string][]island{
		"razor": append([]island{script}, razor...), "cshtml": append([]island{script}, razor...),
		"erb": {script, tags(rubyTag)}, "rhtml": {script, tags(rubyTag)}, "ejs": {script, tags(scriptTag)},
		"eex": {script, tags(elixirTag)}, "leex": {script, tags(elixirTag)}, "heex": {script, tags(elixirTag)},
		"jsp": {script, tags(javaTag)}, "jspx": {script, tags(javaTag)}, "tag": {script, tags(javaTag)},
		"blade.php": append(append([]island{{start: re(`\{!!`), end: "!!}", lang: templateCode}}, page...), island{start: re(`@php\b`), end: "@endphp", lang: looseCopy(php)}),
		"vue":       append(append([]island{}, moustaches[:1]...), bound...),
	}
	for _, ext := range strings.Fields("html htm xhtml twig jinja jinja2 j2 njk liquid hbs handlebars mustache") {
		m[ext] = page
	}
	return m
}()

// islandsOf returns the kinds of code in the file name that is a text.
func islandsOf(name string) []island {
	base := strings.ToLower(path.Base(name))
	if strings.HasSuffix(base, ".blade.php") {
		return embedded["blade.php"]
	}
	return embedded[strings.TrimPrefix(path.Ext(base), ".")]
}

// scriptTypeRE matches the type of a script that isn't one: a template, data.
var scriptTypeRE = re(`(?i)\btype\s*=\s*["']?([^"'\s>]*)`)

func isScript(tag, _ string) bool {
	m := scriptTypeRE.FindStringSubmatch(tag)
	return m == nil || m[1] == "" || m[1] == "module" || strings.Contains(strings.ToLower(m[1]), "script") || m[1] == "text/babel"
}

// razorMarkupRE matches markup in the code of a Razor page, which is text again.
var razorMarkupRE = re(`(?m)^[ \t]*(?:@?<[A-Za-z!/]|@:)|@<`)

func isRazor(_, code string) bool { return !razorMarkupRE.MatchString(code) }

// islands reads a text from i to its end: the literals of its code, and what is
// between the code as one literal each.
func (l *lexer) islands(kinds []island) {
	next := make([][]int, len(kinds)) // the next match of each, where it is in the text
	// How much may be read in vain: anybody can open code a thousand times
	// and never close it.
	left := 8*len(l.text) + 1<<16
	for s := l.i; ; {
		var at []int
		var kind *island
		for k := range kinds {
			if next[k] == nil || next[k][0] < l.i {
				next[k] = l.find(kinds[k].start)
			}
			if at == nil || next[k][0] < at[0] {
				at, kind = next[k], &kinds[k]
			}
		}
		if at == nil || at[0] >= len(l.text) || left < 0 {
			l.i = len(l.text)
			l.lit(s, 0, 0)
			return
		}
		from := at[1]
		if len(at) > 2 {
			from = at[2]
		}
		lits, to, ok := l.island(kind, l.text[at[0]:from], from, at[1])
		if ok && to > from {
			l.i = from
			l.lit(s, 0, 0)
			l.lits = append(l.lits, lits...)
			s, l.i = to, to
		} else {
			l.i, left = max(from, l.i+1), left-(to-from)
		}
	}
}

// find returns where the next match of x and of its group are, or a place
// behind the text.
func (l *lexer) find(x *regexp.Regexp) []int {
	m := x.FindStringSubmatchIndex(l.text[l.i:])
	if m == nil {
		return []int{len(l.text), len(l.text)}
	}
	for i := range m {
		m[i] += l.i
	}
	return m
}

// island reads the code that starts at from. It returns its literals, how far it
// was read, and whether it is understood.
func (l *lexer) island(kind *island, start string, from, end int) (lits []literal, to int, ok bool) {
	code := &lexer{text: l.text[:end], lang: kind.lang, i: from}
	switch {
	case kind.end == "}" || kind.end == ")":
		code.text = l.text
		if !code.inner(kind.end[0]) || code.bad {
			return nil, code.i, false
		}
		end = code.i - 1
	case kind.end != "":
		n := strings.Index(l.text[from:], kind.end)
		if n < 0 {
			return nil, len(l.text), false
		}
		end = from + n
		code.text = l.text[:end]
		fallthrough
	default:
		if code.read(0); code.bad {
			return nil, end, false
		}
	}
	return code.lits, end, kind.is == nil || kind.is(start, l.text[from:end])
}
