package detect

import (
	"encoding/base64"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// drawnFiles are drawings with numbers in them that read as an address.
var drawnFiles = []struct{ name, file, text string }{
	// public/emoji/1f4b4.svg of mastodon/mastodon.
	{"a path", "1f4b4.svg", `<path fill="#5C913B" d="M33 28.5H3c-.827 0-1.5-.673-1.5-1.5V9c0-.827.673-1.5 1.5-1.5h30zM3 8.5v18c0 .275.225.5.5.5h30c.275 0 .5-.225.5-.5V9z"/>`},
	// jhipster_family_member_1.svg of jhipster/jhipster-sample-app.
	{"a path from where the last one ended", "member_1.svg", `<path class="st0" d="m244.8 795.8-2.8 3c0 .3 0 .5.1.8.2.1.3.2.5.2l2.3-2.4v-1.6z"/>`},
	// options/fileicon/material-icon-svgs.json of go-gitea/gitea.
	{"markup in a JSON document", "icons.json", `{"adonis": "<svg viewBox='0 0 32 32'><path d='M16 2c-1.4 0-2.8.2-4.1.6.2.7.5 1.3.9 1.9.9 1.5z' fill='#673ab7'/></svg>"}`},
	{"markup in a JSON document, escaped", "icons.json", `{"adonis": "<svg>\n\t<path d=\"M16 2c.6.2.7.5 1.3.9z\"/></svg>", "a": "{\"b\": \"<path d=\\\"M16 2c.6.2.7.5 1.3.9z\\\"/>\"}"}`},
	{"JSX", "Icon.tsx", "export const Icon = () => <svg>\n\t<path\n\t\td=\"M12 4.5.6.2.7.5z\"\n\t\tfill={color} /></svg>"},
	{"markup in code", "icon.js", `el.innerHTML = '<path fill="none"d="M12 4.5.6.2.7.5z"/>' + "<path d=\"M1.6.2.7 5.5.5.5\"/>"`},
	{"points", "a.html", `<polygon class="st0" points="315 279.43 5.5.5.5 1.6.2.7"/><polyline points='0,0 5.5.5.5,3'/>`},
	{"points in JSX", "Icon.jsx", "<G><Polygon\n  fill=\"red\" points=\"0,0 5.5.5.5 3,1\" /></G>"},
	{"one address and no more", "a.svg", `<path d="M5.5.5.5"/>`},
}

// In a drawing a number may start with its point, behind the number before:
// four of these are no address, although one of the project's has the same
// digits. A file keeps them, whatever is known, and teaches no address. What
// the sandbox then says of the file holds no known value.
func TestAddressInADrawing(t *testing.T) {
	addresses := []string{"5.5.5.5", "1.6.2.7", "6.2.7.5", "5.1.8.2", "1.3.2.5", "225.5.5.5"}
	for _, c := range drawnFiles {
		t.Run(c.name, func(t *testing.T) {
			for _, known := range []bool{true, false} {
				e, st := newEngine(t, Config{})
				if known {
					for _, v := range addresses {
						st.Register(v, marker.IP, store.Origin{Source: store.SourceFile})
					}
				}
				n := len(st.Entries())
				o := store.Origin{Source: store.SourceFile, Ref: c.file}
				res, err := e.RedactFile(c.file, c.text+"\n", ProfileDefault, o)
				if err != nil || res.Text != c.text+"\n" || len(st.Entries()) != n {
					t.Errorf("known %v: %q, %s, %v", known, res.Text, describe(res.Findings), err)
				}
				if got, hits := e.MaskSent(c.text); got != c.text || len(hits) > 0 {
					t.Errorf("what the sandbox says of it: %q", got)
				}
				if hit := e.NewSentScanner().All([]byte(c.text)); hit != nil {
					t.Errorf("a known value in a stream that the sandbox sends")
				}
			}
		})
	}
}

// Everywhere but in a file an address in a drawing is one: git and a server
// put values where the sandbox says, and could put them between the two ends
// of a drawing. All of it comes back.
func TestAddressPutIntoADrawing(t *testing.T) {
	const v = "23.94.71.18"
	for name, text := range map[string]string{
		`git log --format='d="M%an"'`: `d="M` + v + `"`,
		"a line of git's diff":        `+	<path d="M16 2c.6 ` + v + `z"/>`,
		"points":                      `<polygon points="` + v + `"/>`,
	} {
		for _, known := range []bool{true, false} {
			e, st := newEngine(t, Config{})
			if known {
				st.Register(v, marker.IP, store.Origin{Source: store.SourceFile})
			}
			if res := shows(t, e, st, text); strings.Contains(res.Text, v) {
				t.Errorf("%s: %q", name, res.Text)
			}
			if got, _ := e.MaskKnown(text); known && (strings.Contains(got, v) || !everyPath(t, e, text)) {
				t.Errorf("%s: %q", name, got)
			}
		}
	}
}

// What only looks like a drawing is none, and an address in it is hidden, in
// every file and in what the sandbox says.
func TestNoDrawing(t *testing.T) {
	const v = "23.94.71.18"
	for name, text := range map[string]string{
		"text beside a drawing":           `<svg><!-- IP 23.94.71.18.443 > 5.5 --><path d="M1 2"/><text x="1.5">23.94.71.18</text></svg>`,
		"an attribute beside it":          `<path d="M1 2" title="M23.94.71.18"/>`,
		"another name that ends so":       `<a id="M23.94.71.18" data-d="M23.94.71.18" x:d="M1 23.94.71.18"/>`,
		"no path: it has no start":        `<path d="23.94.71.18"/>`,
		"no path: words":                  `<a d="Mail to 23.94.71.18"/>`,
		"no path: a port":                 `<a d="M 23.94.71.18:443"/>`,
		"no path: a prefix length":        `<a d="M 23.94.71.18/24"/>`,
		"no end":                          `<path d="M1 2 23.94.71.18`,
		"another end":                     `<path d="M1 2 23.94.71.18'/>`,
		"an escaped start, a bare end":    `"<path d=\"M1 2 23.94.71.18"`,
		"an expression in it":             "<path d=\"M1 2 23.94.71.18 ${x}\"/>",
		"a setting named points":          `points="23.94.71.18 23.94.71.18"`,
		"points of something else":        `<server points="23.94.71.18 1.5"/>`,
		"points behind a polygon":         `<polygon fill="red"/><server points="23.94.71.18"/>`,
		"points of what is no polygon":    `<polygonal-server points="23.94.71.18"/>`,
		"a table's column named d":        "d\t23.94.71.18\nM\t1.5\n",
		"a program's output":              "IP 23.94.71.18.443 > 192.0.2.7.51234: Flags [S.]",
		"a drawing of more than one line": "<path d=\"M1 2\n23.94.71.18\n1z\"/>",
	} {
		t.Run(name, func(t *testing.T) {
			for _, file := range []string{"icon.svg", "page.html", "Icon.tsx", "notes.txt"} {
				e, st := newEngine(t, Config{})
				st.Register(v, marker.IP, store.Origin{Source: store.SourceFile})
				res, err := e.RedactFile(file, text, ProfileDefault, store.Origin{Source: store.SourceFile, Ref: file})
				if err != nil || strings.Contains(res.Text, v) {
					t.Errorf("%s shows it: %q, %v", file, res.Text, err)
				}
				if got := putBack(st, res.Text); got != text {
					t.Errorf("%s comes back as %q", file, got)
				}
				if got, _ := e.MaskSent(text); strings.Contains(got, v) {
					t.Errorf("what the sandbox says shows it: %q", got)
				}
				if e.NewSentScanner().All([]byte(text)) == nil {
					t.Errorf("no known value in a stream that the sandbox sends")
				}
			}
		})
	}
}

// How far an attribute is looked for has an end. Where that cuts a longer name
// in two, its rest is no attribute of a drawing.
func TestNoDrawingByHalfAName(t *testing.T) {
	const v = "23.94.71.18"
	e, st := newEngine(t, Config{})
	st.Register(v, marker.IP, store.Origin{Source: store.SourceFile})
	for n := range 40 {
		quote := strings.Repeat(`\`, n) + `"`
		text := "id=" + quote + "M" + v + quote
		res, err := e.RedactFile("a.txt", text, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil || strings.Contains(res.Text, v) {
			t.Errorf("shown: %q, %v", res.Text, err)
		}
		if got, _ := e.MaskSent(text); strings.Contains(got, v) || e.NewSentScanner().All([]byte(text)) == nil {
			t.Errorf("shown in what the sandbox says: %q", got)
		}
	}
	const held = len(drawnStream{}.last)
	for n := held - 40; n < held+10; n++ {
		text := `id="M` + strings.Repeat("1", n) + " " + v + `"`
		if e.NewSentScanner().All([]byte(text)) == nil {
			t.Errorf("no known value in a stream, %d digits before it", n)
		}
	}
}

// A drawing hides nothing but addresses, and not one that is to be hidden
// wherever its bytes are.
func TestSecretInADrawing(t *testing.T) {
	digits := strings.Map(func(r rune) rune { return '0' + r%10 }, testkit.Entropy(11, 7))
	for name, c := range map[string]struct {
		value string
		put   func(st *store.Store, v string)
	}{
		"a number that is a password": {digits, func(st *store.Store, v string) {
			st.Register(v, marker.Password, store.Origin{Source: store.SourceFile})
		}},
		"a password that reads as an address": {"23.94.71.18", func(st *store.Store, v string) {
			st.Register(v, marker.Password, store.Origin{Source: store.SourceFile})
		}},
		"an address the user declared": {"23.94.71.18", func(st *store.Store, v string) {
			st.Register(v, marker.IP, store.Origin{Source: store.SourceFile})
			st.Register(v, marker.Declared, store.Origin{Source: store.SourceUser})
		}},
		"an address the sandbox put there": {"23.94.71.18", func(st *store.Store, v string) {
			mk, _ := st.Register(v, marker.IP, store.Origin{Source: store.SourceFile})
			st.MatchEverywhere(marker.FindAll(mk)[0].ID, store.AsBytes)
		}},
	} {
		e, st := newEngine(t, Config{})
		c.put(st, c.value)
		text := `<path d="M1 2.` + c.value + `.5z"/>`
		res, err := e.RedactFile("a.svg", text, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil || strings.Contains(res.Text, c.value) || putBack(st, res.Text) != text {
			t.Errorf("%s: %q, %v", name, res.Text, err)
		}
		if got, _ := e.MaskSent(text); strings.Contains(got, c.value) {
			t.Errorf("%s: what the sandbox says shows it: %q", name, got)
		}
		if e.NewSentScanner().All([]byte(text)) == nil {
			t.Errorf("%s: no known value in a stream that the sandbox sends", name)
		}
	}
}

// A stream that the sandbox sends keeps only the last bytes: far behind the
// start of a long drawing an address is one again.
func TestLongDrawingInAStream(t *testing.T) {
	e, st := newEngine(t, Config{})
	st.Register("5.5.5.5", marker.IP, store.Origin{Source: store.SourceFile})
	icon := func(numbers int) []byte {
		return []byte(`<path d="M1` + strings.Repeat(" 1", numbers) + `.5.5.5.5z"/>`)
	}
	if e.NewSentScanner().All(icon(4000)) != nil || len(e.SentHits(string(icon(40000)))) > 0 {
		t.Error("a known value in a drawing")
	}
	testkit.Check(t, testkit.FalsePositive, e.NewSentScanner().All(icon(40000)) == nil, "a known value in a drawing of 80 KB")
}

// Places of the same kind that are read as text: an address is hidden there,
// and all of it comes back.
func TestDrawingInAnotherForm(t *testing.T) {
	for name, c := range map[string]struct{ file, text string }{
		// The icons of lucide and of material-icon-theme are such strings.
		"a string of code":                {"icons.ts", `export const Zap = [["path", { d: "M16 2c.6.2.7.5.5.5.5z", key: "1" }]];`},
		"a string of JSON":                {"icons.json", `{"zap": {"d": "M16 2c.6.2.7.5.5.5.5z"}}`},
		"a style":                         {"a.css", `.a { clip-path: path("M16 2c.6.2.7.5.5.5.5z"); }`},
		"a drawing of Android's":          {"ic_zap.xml", `<path android:pathData="M16 2c.6.2.7.5.5.5.5z"/>`},
		"a drawing of XAML's":             {"Icons.xaml", `<Path Fill="Red" Data="M16 2c.6.2.7.5.5.5.5z"/>`},
		"a path along which to move":      {"a.svg", `<animateMotion path="M16 2c.6.2.7.5.5.5.5z"/>`},
		"markup in an attribute":          {"a.html", `<iframe srcdoc="<path d=&quot;M16 2c.6.2.7.5.5.5.5z&quot;/>"></iframe>`},
		"more than one line":              {"a.svg", "<path d=\"M16 2c.6\n\t.2.7.5.5.5.5z\"/>"},
		"base64":                          {"a.css", "a { background: url(data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(`<svg><path d="M16 2c.6.2.7.5.5.5.5z"/></svg>`)) + "); }"},
		"an attribute with an expression": {"a.tsx", "<path d={`M16 ${y}c.6.2.7.5.5.5.5z`}/>"},
	} {
		e, st := newEngine(t, Config{})
		st.Register("5.5.5.5", marker.IP, store.Origin{Source: store.SourceFile})
		res, err := e.RedactFile(c.file, c.text, ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil || putBack(st, res.Text) != c.text {
			t.Errorf("%s comes back as %q, %v", name, putBack(st, res.Text), err)
		}
		testkit.Check(t, testkit.FalsePositive, res.Text == c.text, "%s: %q", name, res.Text)
	}
}
