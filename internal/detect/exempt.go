package detect

import (
	"slices"
	"strings"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// An exemption is a kind of place where a value is none, by what stands
// around it: an address is a version under a key that says so, and a few
// numbers in a drawing. Each could be a door out of the sandbox. It can have a
// value put into such a place that it knows only the marker of, and would read
// it there. So all of them hold under the same two rules (surroundings.judge):
//
//   - What is known to be a value is none only in a file, the user's as it
//     stands. What git prints, a server answers or a program says, the sandbox
//     can choose the surroundings of (git log --format='version: %s'). Where it
//     does (Origin.Chosen), nothing is none.
//   - A value that the sandbox put somewhere by its marker is none nowhere
//     (store.MatchEverywhere). fsproj.stayHidden makes it one of these when it
//     would show where it is put back, or leaves the marker there.
//
// They are in this list and nowhere else. The tests put values of every kind
// into the places of each, by every way the sandbox has (fsproj's
// TestDoors, gitexec's TestDoorsOfGit, egress' TestDoorsOfAnswers), so that a
// new one is tried by them too.
type exemption struct {
	name string
	// at reports whether f is at such a place of t. Those of a JSON document
	// have none: redactJSONText asks for them.
	at func(t *surroundings, f Finding) bool
	// open: what nobody knows as a value yet is none in other texts either.
	open bool
	// always: in a file it holds for what the sandbox put there as well.
	always bool
	// places are texts of the files that can have such a place, where %s is.
	places [][2]string
}

var exemptions = []exemption{
	{
		// 2001:db8::10.0.0.1 is an example's address, and 10.0.0.1 half of it.
		name: "a half of an address that is no secret",
		at:   func(t *surroundings, f Finding) bool { return store.NonSecret(wholeAddress(t.text, f)) },
		open: true,
		places: [][2]string{
			{"a.txt", "at 2001:db8::%s now\n"},
			{"b.txt", "at ff02::%s now\n"},
		},
	},
	{
		// 34.120.5.6 is one of 234.120.5.6, which is no machine's (multicast).
		name: "a piece of an open address",
		at: func(t *surroundings, f Finding) bool {
			return f.of != nil && inOpenAddress(f.of, t.text, f.Start, f.End)
		},
		places: [][2]string{{"a.txt", "at 2%s now\n"}},
	},
	{
		name:   "a number of a drawing",
		at:     (*surroundings).drawn,
		places: [][2]string{{"a.svg", "<path d=\"M%s\"/>\n"}, {"b.html", "<polygon points=\"%s 1,2\"/>\n"}, {"c.json", "{\"a\": \"<path d='M%s'/>\"}\n"}},
	},
	{
		// Only for what nobody knows: a known address is one there too.
		name: "a version by the words before it",
		at: func(t *surroundings, f Finding) bool {
			addr, _, _ := strings.Cut(t.text[f.Start:f.End], "/")
			return f.Rule == "ipv4" && versionContext(t.text, f.Start, f.Start+len(addr))
		},
		open: true,
		places: [][2]string{
			{"a.txt", "at v%s now\n"},
			{"b.txt", "it is version %s now\n"},
			// Another number (otherNumber, releaseHeading). A program's version
			// in a user agent, a section and what a package was raised to are
			// no such places for an address like the tests'.
			{"c.txt", "Mozilla/5.0 (X11; en-US; rv:%s) Gecko/20100101\n"},
			{"d.txt", "urn:oid:%s\n"},
			{"e.yml", "image: apache/tika:%s\n"},
			{"f.md", "https://x.org/a/releases/tag/%s\n"},
			{"g.md", "[%s](https://x.org/a/releases/tag/%s)\n"},
			{"h.md", "## %s - 2024-03-01\n"},
			{"i.md", "## %s\n\n## 3.3.2\n"},
			{"j.txt", "[GeneratedCode(\"tool\", \"%s\")]\n"},
		},
	},
	{
		name: "a version by its place in a manifest",
		at:   func(t *surroundings, f Finding) bool { return t.versions.place(f) },
		open: true,
		places: [][2]string{
			{"a.yml", "version: %s\n"},
			{"b.yml", "specifier: \">=1.0,<%s\"\n"},
			{"c.json", "{\"a\": \"version: %s\"}\n"},
			{"d.toml", "version = \"%s\"\n"},
			{"e.xml", "<Version>%s</Version>\n"},
			{"f.csproj", "<PackageVersion Include=\"a\" Version=\"%s\" />\n"},
			{"g.env", "APP_VERSION=%s\n"},
			{"h.yml", "version: 0.0.0-%s\n"},
			{"i.txt", "flask==2.0.1\nclick==%s\n"},
			{"j.yml", "a: \"email-validator>=2.1,<%s\"\n"},
			{"k.yml", "dependencies:\n  a/b: %s\n"},
			{"l.toml", "[dependencies]\na = \"%s\"\n"},
			{"m.toml", "[dependencies]\na = \"<=%s\"\n"},
			{"n.toml", "[versions]\na = \"%s\"\n"},
			{"o.gradle", "implementation 'org.xerial:sqlite-jdbc:%s'\n"},
			{"p.gradle", "implementation 'org.xerial:%s:1.2.3'\n"},
			{"q.gradle", "implementation 'org.%s:driver:1.2.3'\n"},
			{"Gemfile", "gem 'x', '%s'\n"},
			{"Gemfile.lock", "GEM\n  specs:\n    x (%s)\n"},
			{"r.txt", "click-%s-py3-none-any.whl\n"},
			{"s.txt", "click-%s.tar.gz#sha256=ab\n"},
			{"t.yml", "  rpassword@%s\n"},
			{"u.yml", "  rpassword@1.2.3-%s\n"},
		},
	},
	{
		name:   "a version by its place in a JSON document",
		open:   true,
		places: [][2]string{{"a.json", "{\"version\": \"%s\"}\n"}, {"b.json", "{\"dependencies\": {\"a/b\": \"%s\"}}\n"}, {"c.json", "{\"a\": \"{\\\"version\\\": \\\"%s\\\"}\"}\n"}},
	},
	{
		// Every page of the app shows it: Clerk's, Stripe's and Paystack's key
		// for browsers, Supabase's, Mapbox's and Flutterwave's. The name in
		// front has to say so and the form as well, so that no other value is
		// let through, and none that a program holds by a silent name.
		name: "a key that is published by its name and its form",
		at: func(t *surroundings, f Finding) bool {
			return publicNameRE.MatchString(t.text[max(0, f.Start-maxPublicName):f.Start]) && publicKeyRE.MatchString(t.text[f.Start:f.End])
		},
		open: true,
		places: [][2]string{
			{"v.env", "NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=%s\n"}, {"k.txt", "const o = { publishableKey: '%s' };\n"},
			{"g.json", "{\"publishableKey\": \"%s\"}\n"},
		},
	},
	{
		// With a marker in its place the document would be none any more.
		name:   "a number of a JSON document",
		always: true,
		places: [][2]string{{"d.json", "{\"a\": %s}\n"}, {"e.json", "{\"a\": [1, %s]}\n"}, {"f.json", "{\"a\": \"{\\\"b\\\": %s}\"}\n"}},
	},
}

var (
	publicKeyRE = re(`^(?:pk_(?:test|live|dev|prod)_|sb_publishable_|pk\.eyJ|FLWPUBK(?:_TEST)?-)[A-Za-z0-9_.\-]+[$=]*$`)
	// publicNameRE matches the name of a setting that is published, up to its
	// value: NEXT_PUBLIC_STRIPE_KEY=, publishableKey: ', ${PUBLISHABLE_KEY:-.
	publicNameRE = re(`(?i)publi(?:c|shable)[A-Za-z0-9_.\-]*\\?["'\x60\]]?(?:\s+value)?\s*(?:=>|:=|:-|\|\||\?\?|[=:(,>])?\s*\\?["'\x60]?$`)
)

// maxPublicName is how much is read before a key for the name that has it.
const maxPublicName = 96

// published reports whether v, the value of the setting key, is a key that is
// meant for everybody who looks at a page.
func published(key, v string) bool {
	return publicKeyRE.MatchString(v) && publicNameRE.MatchString(key)
}

// ExemptPlaces returns the texts of all exemptions, each with the name of a
// file that can hold it and %s where a value is none, for the tests of what
// writes one there.
func ExemptPlaces() [][2]string {
	var out [][2]string
	for _, x := range exemptions {
		out = append(out, x.places...)
	}
	return out
}

// surroundings is a text, and what the exemptions have read of it.
type surroundings struct {
	text     string
	versions versions
	drawings drawings
}

func surroundingsOf(text string) *surroundings {
	return &surroundings{text: text, versions: versions{text: text}, drawings: drawings{text: text}}
}

// judge marks the finding f as spared when it is none in a file, and as open
// when it is none in most other texts either.
func (t *surroundings) judge(f *Finding) {
	for i := range exemptions {
		if x := &exemptions[i]; x.at != nil && !f.moved() && x.at(t, *f) {
			f.spared, f.open = true, f.open || x.open && f.of == nil
		}
	}
}

// moved reports whether f is a known value that the sandbox put somewhere by
// its marker.
func (f *Finding) moved() bool { return f.of != nil && f.of.Everywhere != 0 }

// drawn reports whether f is a number in a drawing.
func (t *surroundings) drawn(f Finding) bool {
	return f.Type == marker.IP && dotted(t.text[f.Start:f.End]) && (f.of == nil || canBePiece(f.of)) && t.drawings.hold(f.Start, f.End)
}

// stays reports whether text, a version by its place in a JSON document of o,
// holds nothing that is a value all the same: in paranoid mode a private network's
// address is one.
func (e *Engine) stays(text string, o store.Origin) bool {
	return !(e.paranoid && privateIn(text)) && !o.Chosen && !slices.ContainsFunc(e.knownValues().find(text), func(f Finding) bool { return !o.InFile || f.moved() })
}
