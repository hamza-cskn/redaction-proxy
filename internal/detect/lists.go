package detect

import (
	"cmp"
	"encoding/json"
	"slices"
	"sort"
	"strings"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// JSON has no string of several lines, so a program often writes a text as a
// list of its lines: a notebook its cells and what they printed, a settings
// file a private key, a template a script (Fn::Join). A log service puts each
// line into an object of its own. redactJSONText reads such a document string
// by string, and a private key, or a name above its value, is in none of them.
// So these strings are read together as well. What is found in several is
// hidden in each by itself: the document keeps its strings, and each comes
// back alone, whatever becomes of the others.

// lines is strings of a document as one text, each on lines of its own.
type lines struct {
	strings.Builder
	at []lineOf // in order
}

// lineOf is where a string starts in lines, and in the document.
type lineOf struct{ start, end, lit int }

// add adds the string of the document's text[lit:end].
func (l *lines) add(text string, lit, end int) {
	var s string
	if json.Unmarshal([]byte(text[lit:end]), &s) != nil {
		return
	}
	if l.Len() > 0 && !strings.HasSuffix(l.String(), "\n") {
		l.WriteByte('\n')
	}
	l.at = append(l.at, lineOf{l.Len(), l.Len() + len(s), lit})
	l.WriteString(s)
}

// put puts what of text[start:end] is in one of the strings into found, for
// each string where its literal starts.
func (l *lines) put(found map[int][]Finding, f Finding) {
	for i := sort.Search(len(l.at), func(i int) bool { return l.at[i].end > f.Start }); i < len(l.at) && l.at[i].start < f.End; i++ {
		at := l.at[i]
		g := f
		g.Start, g.End = max(f.Start, at.start)-at.start, min(f.End, at.end)-at.start
		if g.Start < g.End {
			found[at.lit] = append(found[at.lit], g)
		}
	}
}

// within reports whether f is in one of the strings.
func (l *lines) within(f Finding) bool {
	i := sort.Search(len(l.at), func(i int) bool { return l.at[i].end >= f.End })
	return i < len(l.at) && l.at[i].start <= f.Start
}

var (
	// textLinesRE finds a string of several lines: a text, and not a line of one.
	textLinesRE = re(`^"(?:[^"\\]|\\[^n])*\\n(?:\\[nrt]| )*(?:[^"\\ ]|\\[^nrt])`)
	// lineEndRE finds a line that says that there is a next one. A list of words
	// is no text, and would read as one that is folded (foldedBlocks).
	lineEndRE   = re(`(?:\\n|\\\\)"$`)
	keyNumberRE = re(`[0-9]+`)
)

// cellsOf returns the name of a file in the language of the cells of text, if that
// is a notebook, and "" if not. A part of a long one is known by its cells, since
// "nbformat" stands behind them.
func cellsOf(text string) string {
	const cell = `"cell_type"`
	var doc struct {
		Format   int             `json:"nbformat"`
		Cells    json.RawMessage `json:"cells"`
		Metadata struct {
			Language struct {
				Extension string `json:"file_extension"`
			} `json:"language_info"`
		} `json:"metadata"`
	}
	if !strings.Contains(text, `"nbformat"`) && !strings.Contains(text, cell) || json.Unmarshal([]byte(text), &doc) != nil ||
		doc.Format == 0 && !strings.Contains(string(doc.Cells), cell) {
		return ""
	}
	return "cell" + cmp.Or(doc.Metadata.Language.Extension, ".py")
}

// acrossStrings returns what is found in the strings of the JSON document text,
// lits, when they are read together: for each string where its literal starts.
// With shown, only what is in lists that reach into those parts of text.
func (e *Engine) acrossStrings(text string, lits [][2]int, p Profile, o store.Origin, shown [][2]int) map[int][]Finding {
	found := map[int][]Finding{}
	// "url": "ftp://bob:secret@host", "password": "secret"
	next := 0
	for _, f := range otherForms(text, urlPasswords(text)) {
		for next < len(lits) && lits[next][1] < f.End {
			next++
		}
		if next < len(lits) && lits[next][0] < f.Start {
			if s := lits[next][0] + 1; !strings.Contains(text[s:f.End], `\`) {
				f.Start, f.End = f.Start-s, f.End-s
				found[s-1] = append(found[s-1], f)
			}
		}
	}
	// A key's lines are in one list, or in lists or objects next to each other,
	// under one name but for its number.
	if len(armorLines(text)) > 0 {
		places, key := map[string]*lines{}, ""
		for _, m := range lits {
			place := "" // in a list
			switch {
			case nextNonSpace(text, m[1]) == ':':
				key = keyNumberRE.ReplaceAllString(text[m[0]:m[1]], "0") // "line1", "line2"
				continue
			case prevNonSpace(text, m[0]) == ':':
				place = key
			}
			if places[place] == nil {
				places[place] = &lines{}
			}
			places[place].add(text, m[0], m[1])
		}
		for _, l := range places {
			// A sign behind the last: a word at the end of the text would be the
			// last line of a key that is cut, whatever its own string is.
			all, _ := e.maskRegistered(l.String() + "\n.")
			for _, f := range keyBlocks(all) {
				if l.within(f) {
					l.put(found, f)
					continue
				}
				for _, line := range keyLines(all, f.Start, f.End) {
					g := f
					g.Start, g.End, g.weak = line[0], line[1], line[1]-line[0] < minKeyRun
					l.put(found, g)
				}
			}
		}
	}
	code, key := "", "" // key: of the member read last
	if p == ProfileDefault {
		code = cellsOf(text)
	}
	var list lines
	seen := shown == nil // whether something of list is shown
	read := func() {
		if !seen {
			list = lines{}
			return
		}
		var named []Finding
		if code != "" && len(list.at) > 0 {
			if src := readSource(code, list.String()); src != nil {
				named = namedInAny(list.String(), src)
			}
		}
		if len(list.at) > 1 || len(named) > 0 {
			for _, f := range e.scanWith(list.String(), p, o, nil, named...) {
				// Of a key only its lines are values, not its armor.
				if armor := f.Type == marker.PrivateKey || f.Type == marker.Certificate || f.Type == marker.PublicKey; !armor || list.within(f) {
					list.put(found, f)
				}
			}
		}
		list, seen = lines{}, shown == nil
	}
	for i, m := range lits {
		if i > 0 && (strings.Trim(text[lits[i-1][1]:m[0]], " \t\r\n") != "," || !lineEndRE.MatchString(text[lits[i-1][0]:lits[i-1][1]])) {
			read()
		}
		switch c := prevNonSpace(text, m[0]); {
		case nextNonSpace(text, m[1]) == ':':
			key = text[m[0]:m[1]]
		case c == ':' && key == `"source"`, // a cell in one string
			c != ':' && !textLinesRE.MatchString(text[m[0]:m[1]]):
			list.add(text, m[0], m[1])
			seen = seen || meets(shown, m[0], m[1])
		default:
			read()
		}
	}
	read()
	return found
}

// redactLine redacts s, a string of a document, where more was found in it when
// it was read together with others. r is what it is by itself.
func (e *Engine) redactLine(s string, r Result, more []Finding, p Profile, o store.Origin) (Result, error) {
	hidden := r.hidden()
	if !slices.ContainsFunc(more, func(f Finding) bool {
		i := sort.Search(len(hidden), func(i int) bool { return hidden[i][1] >= f.End })
		return i == len(hidden) || f.Start < hidden[i][0]
	}) {
		return r, nil
	}
	document := r.Text != s && JSONDocument(s)
	if !document { // what its key says of it, no scan finds again
		more = append(more, r.Findings...)
	}
	res, err := e.apply(s, e.scanWith(s, p, o, nil, more...), o)
	if err == nil && document {
		return e.Redact(s, p, o) // now the values are known
	}
	return res, err
}
