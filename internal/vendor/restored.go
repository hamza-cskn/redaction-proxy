package vendor

import (
	"regexp"
	"slices"
	"strings"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// How a value goes back to the agent, and what is kept of it.

// target is where a string of a tool's input goes.
type target struct {
	file, key string // the file by its name in the workspace; "": the input names none
	json      bool   // lines of a JSON document
}

// show returns s, which the model wrote, with the values. to: it is a tool's input; nil:
// a text.
func (d *direct) show(to *target, s string) string {
	var at []shown
	grown, last := 0, 0
	var rest strings.Builder // s without what stood for a value
	out := d.resolv.ResolveIn(s, func(s string, start, end int, e store.Entry, real string) string {
		if to != nil {
			real = d.place(to, s, start, end, e, real)
		}
		rest.WriteString(s[last:start] + " ")
		last = end
		if e.Unmatched && real == e.Value {
			at = append(at, shown{e.ID, start + grown, start + grown + len(real)})
		}
		grown += len(real) - (end - start)
		return real
	})
	for _, v := range at {
		d.rememberPlace(out, v)
	}
	out = d.uncut(out, to)
	d.resolv.Remember(out, s)
	rest.WriteString(s[last:])
	d.tellStray(to, rest.String())
	return out
}

// place returns real with the escapes that it needs at s[start:end].
func (d *direct) place(to *target, s string, start, end int, e store.Entry, real string) string {
	if to.json {
		if own := d.ownSpelling(to, s[start:end]); own != "" && real == e.Value {
			return own
		}
	}
	if d.doubtful(to, s, start, end, real, e.Ref) {
		d.tellDoubt(to, e.ID, string(e.Type))
	}
	if to.json {
		return detect.InJSON(s, start, real)
	}
	return real
}

func (d *direct) ownSpelling(to *target, found string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.spelled[to.file+"\x00"+found]
}

// doubtful reports whether real may need other escapes at s[start:end] than it gets. The
// store has it as it stood in the file from; how a program or another language writes it
// is in no data.
func (d *direct) doubtful(to *target, s string, start, end int, real, from string) bool {
	special := "\"'\\"
	switch {
	case to.file != "" && to.file == from:
		return false
	case to.json: // its own escapes are known, but not whether real has some of its file's already
		return strings.Contains(real, `\`) && !isJSON(from, "", "")
	case to.file == "":
		special += "$` "
	}
	if strings.ContainsAny(real, special) {
		return true
	}
	if !strings.Contains(strings.TrimRight(real, "\r\n"), "\n") {
		return false
	}
	// Several lines, as a key has: they go in as they are if they stand alone.
	before, after := s[strings.LastIndexByte(s[:start], '\n')+1:start], s[end:]
	if i := strings.IndexByte(after, '\n'); i >= 0 {
		after = after[:i]
	}
	return strings.TrimSpace(before+after) != ""
}

func (d *direct) tellDoubt(to *target, id, typ string) {
	where := to.file
	if where == "" {
		where = "a command or another input without a file"
	}
	d.raiseOnce("doubt "+id+" "+where, "a value went into a tool's input as it is, and may need other quotes or escapes there: look at it", id, typ, where)
}

// uncut puts back what was too large for a marker.
func (d *direct) uncut(s string, to *target) string {
	var b strings.Builder
	last := 0
	for _, m := range detect.CutPattern.FindAllStringIndex(s, -1) {
		cut := s[m[0]:m[1]]
		d.mu.Lock()
		real, ok := d.cuts[cut]
		d.mu.Unlock()
		if !ok {
			continue
		}
		if to != nil {
			if own := d.ownSpelling(to, cut); to.json && own != "" {
				real = own
			} else {
				if d.doubtful(to, s, m[0], m[1], real, "") {
					d.tellDoubt(to, "", "")
				}
				if to.json {
					real = detect.InJSON(s, m[0], real)
				}
			}
		}
		b.WriteString(s[last:m[0]] + real)
		last = m[1]
	}
	return b.String() + s[last:]
}

// strayRE is what looks like a marker or a stand-in. One with a letter wrong stands for
// nothing, and nobody guesses for what.
var strayRE = regexp.MustCompile(`(?i)__redacted_\w*|\w*redacted_[a-z_]*_[0-9a-f]{8,}\w*|[0-9a-f]{32}|[\w-]+\.redacted\.test\b|[\w+-]+(?:@|%40)redacted\.example\.com\b|\bfacade[a-z]*[0-9][a-z0-9]{8,}|\b198\.19\.\d{1,3}\.\d{1,3}\b`)

// tellStray tells of what stands in rest and stands for no value.
func (d *direct) tellStray(to *target, rest string) {
	for _, s := range strayRE.FindAllString(rest, -1) {
		if len(s) == marker.IDLen && !strings.Contains(s, "_") {
			if _, ok := d.store.InScope(strings.ToLower(s)); !ok {
				continue // some hash
			}
		}
		if detect.IsCut(s) {
			d.mu.Lock()
			_, ok := d.cuts[s]
			d.mu.Unlock()
			if ok {
				continue
			}
		}
		where := "in a text of the model's"
		if to != nil && to.file != "" {
			where = "in a tool's input for " + to.file
		} else if to != nil {
			where = "in a tool's input"
		}
		d.raiseOnce("stray "+s+where, "the model wrote what looks like a marker and stands for no value that is known here: the agent got it as it is", "", "", cutTo(s, 80)+" "+where)
	}
}

func cutTo(s string, n int) string { return s[:min(len(s), n)] }

// A plain word that a rule found as a password is hidden where a rule finds it, and not
// everywhere: it may be a word of the code. But where the model had a marker for it, and the
// agent the word, the word is known to be the password. The agent sends that text again, and
// mostly as it was (leaf.Recall). If it has cut something off, or the proxy was started
// anew, the word is told by what stands beside it: sums of that are kept in the store.

// shown is where the value with this ID stands in a text for the agent.
type shown struct {
	id         string
	start, end int
}

// beside is how many characters on a side of the word tell its place, blanks not counted: an
// agent may wrap or trim a text.
const beside = 8

// sides returns them, fewer at an end of the text.
func sides(s string, start, end int) (left, right string) {
	var l, r []byte
	for i := start - 1; i >= 0 && len(l) < beside; i-- {
		if s[i] > ' ' {
			l = append(l, s[i])
		}
	}
	for i := end; i < len(s) && len(r) < beside; i++ {
		if s[i] > ' ' {
			r = append(r, s[i])
		}
	}
	slices.Reverse(l)
	return string(l), string(r)
}

// places are the sums for a place: one side is enough if it is long enough, and in a
// shorter text both have to be the same.
func places(id, left, right string) (out [][32]byte) {
	if len(left) == beside {
		out = append(out, relayHash("restored, left", id, left))
	}
	if len(right) == beside {
		out = append(out, relayHash("restored, right", id, right))
	}
	if len(out) == 0 {
		out = append(out, relayHash("restored", id, left, right))
	}
	return out
}

func (d *direct) rememberPlace(text string, v shown) {
	left, right := sides(text, v.start, v.end)
	for _, sum := range places(v.id, left, right) {
		d.store.AddRelayed(sum)
	}
}

// hideRestored returns s with such words as their markers.
func (d *direct) hideRestored(s string) string {
	for _, e := range d.weakOnes() {
		var b strings.Builder
		last := 0
		for from := 0; ; {
			i := strings.Index(s[from:], e.Value)
			if i < 0 {
				break
			}
			start := from + i
			end := start + len(e.Value)
			from = end
			if start > 0 && inWord(s[start-1]) || end < len(s) && inWord(s[end]) {
				continue
			}
			left, right := sides(s, start, end)
			if slices.ContainsFunc(places(e.ID, left, right), d.store.Relayed) {
				b.WriteString(s[last:start] + marker.Format(e.Type, e.ID))
				last = end
			}
		}
		if last > 0 {
			s = b.String() + s[last:]
		}
	}
	return s
}

func inWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z' || c >= 0x80
}

func (d *direct) weakOnes() []store.Entry {
	version := d.store.Version()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.weakAt != version {
		d.weak = slices.DeleteFunc(d.store.Entries(), func(e store.Entry) bool { return !e.Unmatched || e.Value == "" })
		d.weakAt = version
	}
	return d.weak
}
