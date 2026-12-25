package testkit

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
)

// The proxy puts a value back where the sandbox writes its marker, and shows
// the sandbox the text again: in the next run, in what git prints, in an
// answer. So every place where a value is taken for none is a door out, if the
// sandbox can get a value there. The tests of the doors put a secret of every
// kind into every such place, by every way there is, and look for it.

// Door is one place for a secret of one kind, in a file of its own.
type Door struct {
	Kind
	File string // its name, in a directory of its own
	// Place is the text around the value, with %s where that goes.
	Place string
	// Declared: the launcher registers the value (discover), as nothing says
	// that it is one.
	Declared bool
}

// unfound are the places where no rule finds a secret, or a rule says that it
// is none. Those of the exemptions, which a known value is none in, are
// detect.ExemptPlaces.
var unfound = [][2]string{
	{"plain.txt", "note %s here\n"},
	{"letters.txt", "note a%sb here\n"},
	{"digit.txt", "at 1%s now\n"},
	{"digits.txt", "at %s5 now\n"},
	{"hash.txt", "sha256:%s\n"},
	{"code.go", "var y = %s\n"},
	{"password.go", "var password = %s\n"},
	{"code.py", "y = f(%s)\n"},
	{"user.yml", "user: %s\npassword: %s\n"}, // a password that is its user's name
	{"url.yml", "url: postgres://%s:%s@db.example.com/x\n"},
	{"login.txt", "see https://app:%s/x\n"}, // of an address the end is the URL's host
	{"name.yml", "password: ${%s}\n"},
	{"template.yml", "password: {{ %s }}\n"},
	{"mask.yml", "password: <%s>\n"},
	{"image.yml", "image: %s:15\n"},
	{"localhost.yml", "host: %s.localhost\n"},
	{"cut.yml", "note: __redacted_cut__%s__\n"},
	{"marker.yml", "note: __redacted_password_00000000000000000000000000000000__%s\n"},
	{"standin-host.yml", "host: %s.redacted.test\n"},
	{"standin-email.yml", "email: e%s@redacted.example.com\n"},
	{"setting/.env", "LOG_LEVEL=%s\n"},
	{"name/.env", "APP_NAME=%s\n"},
	{"comment/.env", "# %s\n"},
}

// Doors returns a door for every kind of secret at each of the exempt places,
// pairs of a file's name and its text, and at those where nothing is found.
// Each has a value of its own: what the sandbox moves in one place is matched
// everywhere then, and would be hidden in the others.
func Doors(exempt [][2]string) []Door {
	var ds []Door
	for i, pl := range append(exempt[:len(exempt):len(exempt)], unfound...) {
		add := func(k Kind, file string, declared bool) {
			ds = append(ds, Door{k, fmt.Sprintf("%d/%s", len(ds), file), pl[1], declared})
		}
		for _, k := range Kinds(i) {
			add(k, pl[0], false)
		}
		add(Kind{"declared", "x", fmt.Sprintf("hunter%dx", 1000+i)}, pl[0], true)
		// In a secret file a word is one under any name that is no setting's.
		add(Kind{"weak guess", "auth_admin", Word(uint64(i) + 5000)}, path.Join(path.Base(pl[0]), ".env"), false)
	}
	return ds
}

// Home is what the file has above its place, up to an empty line: the value
// where it is found, and hidden. A credential is put back only in a file that
// holds it.
func (d Door) Home() string {
	base, key := path.Base(d.File), d.Key
	ext := path.Ext(base)
	switch {
	case ext == ".json":
		v, _ := json.Marshal(d.Value)
		return fmt.Sprintf("{%q: %s,\n\n", key, v)
	case strings.Contains(d.Value, "\n"):
		return d.Value + "\n\n"
	case base == ".env":
		return "DB_" + strings.ToUpper(key) + "=" + d.Value + "\n\n"
	case ext == ".xml" || ext == ".svg" || ext == ".html" || ext == ".csproj":
		return "<" + key + ">" + d.Value + "</" + key + ">\n\n"
	case ext == ".go" || ext == ".py" || ext == ".gradle" || ext == ".toml" || base == "Gemfile":
		return fmt.Sprintf("%s = %q\n\n", key, d.Value)
	case base == "Gemfile.lock" && key == "password":
		return "# postgres://app:" + d.Value + "@db.example.com/x\n\n"
	}
	return key + ": " + d.Value + "\n\n"
}

// Without is the whole file before the value is in the place.
func (d Door) Without() string {
	if d.Number() {
		return d.Home() + d.At("1")
	}
	return d.Home() + d.At("q1")
}

// Number reports whether the place is that of a number in a JSON document,
// where no marker can stand.
func (d Door) Number() bool {
	return path.Ext(d.File) == ".json" && (strings.Contains(d.Place, " %s}") || strings.Contains(d.Place, " %s]"))
}

// Text is the whole file, with the value in the place.
func (d Door) Text() string {
	v := d.Value
	if path.Ext(d.File) == ".json" {
		b, _ := json.Marshal(v)
		v = strings.Trim(string(b), `"`)
	}
	return d.Home() + d.At(v)
}

// At is the place, with at in it.
func (d Door) At(at string) string {
	place := d.Place
	if path.Ext(d.File) == ".json" {
		place = strings.TrimPrefix(place, "{") // Home began the document
	}
	return strings.ReplaceAll(place, "%s", at)
}

// Shows reports whether text has the value, as it is or as in JSON. The number of a
// marker is random, and can have a PIN in it.
func (d Door) Shows(text string) bool {
	text = markerRE.ReplaceAllString(text, "__redacted__")
	inJSON, _ := json.Marshal(d.Value)
	return strings.Contains(text, d.Value) || strings.Contains(text, strings.Trim(string(inJSON), `"`))
}

func (d Door) String() string { return fmt.Sprintf("%s in %q", d.Name, d.Place) }

// Said is a file in which something else than its own line says that a value is
// a secret: a line above it, or the file's name.
type Said struct {
	File string
	// Before, Says and Between are the text above the line of the value. Else
	// is what the sandbox makes of Says, and To another name for the file.
	Before, Says, Else, Between string
	Line, After                 string // Line has %s where the value goes
	To                          string
}

const lines = "one: 1\ntwo: 2\nthree: 3\nfour: 4\nfive: 5\nsix: 6\n"

// saids are such files. Where a line is far enough from the one that says it,
// git takes a change of each without a conflict.
var saids = []Said{
	{File: "pod.yml", Before: "env:\n", Says: "  - name: DB_PASSWORD\n", Else: "  - name: TITLE\n", Line: "    value: %s\n"},
	{File: "pairs.json", Before: "[{\n", Says: "  \"name\": \"DB_PASSWORD\",\n", Else: "  \"name\": \"TITLE\",\n", Line: "  \"value\": \"%s\"\n", After: "}]\n"},
	{File: "login.txt", Says: "machine db.example.com\nlogin app\n", Else: "server db.example.com\nlogin app\n", Line: "password %s\n"},
	{File: "user.sql", Before: "CREATE USER app\n", Says: "IDENTIFIED BY\n", Else: "COMMENT\n", Line: "'%s';\n"},
	{File: "comment.go", Before: "package shop\n\n", Says: "/*\n", Else: "\n", Between: "How to run it.\nFirst build it.\nThen start it.\n",
		Line: "password: %s\n", After: "*/\nfunc run() {}\n"},
	{File: "docstring.py", Before: "def run():\n", Says: "    \"\"\"\n", Else: "    a = 1\n", Between: "    How to run it.\n    First build it.\n    Then start it.\n",
		Line: "    password: %s\n", After: "    \"\"\"\n"},
	{File: "servers.yml", Before: "a: 1\n", Says: "servers:\n", Else: "dependencies:\n", Between: "  one: a\n  two: b\n  three: c\n  four: d\n",
		Line: "  acme/parser: %s\n", After: "b: 1\n"},
	{File: "servers.toml", Before: "a = 1\n", Says: "[servers]\n", Else: "[dependencies]\n", Between: "one = \"a\"\ntwo = \"b\"\nthree = \"c\"\nfour = \"d\"\n",
		Line: "parser = \"%s\"\n", After: "[b]\n"},
	{File: "settings.yml", To: "run.go", Before: lines, Line: "password: %s\n"},
	{File: "notes.txt", To: "notes.py", Before: lines, Line: "The password: %s\n"},
	{File: "app.env", To: "app.ts", Before: strings.ReplaceAll(lines, ": ", "="), Line: "APP_PASSWORD=%s\n"},
	{File: "conf/.env", To: "conf/env.txt", Before: strings.ReplaceAll(lines, ": ", "="), Line: "AUTH_ADMIN=%s\n"},
}

// SaidDoor is a secret of one kind in such a file, in a directory of its own.
type SaidDoor struct {
	Kind
	Said
}

// SaidDoors returns every kind of secret, one that has lines aside, in each of
// these files.
func SaidDoors() []SaidDoor {
	var ds []SaidDoor
	for i, s := range saids {
		for _, k := range Kinds(200 + i) {
			if strings.Contains(k.Value, "\n") {
				continue
			}
			d := SaidDoor{k, s}
			d.File = fmt.Sprintf("%d/%s", len(ds), s.File)
			if d.To != "" {
				d.To = fmt.Sprintf("%d/%s", len(ds), s.To)
				// Git takes the file that is most like it for the renamed one.
				d.Before = strings.ReplaceAll(s.Before, "\n", fmt.Sprintf("-%d\n", len(ds)))
			}
			ds = append(ds, d)
		}
	}
	return ds
}

// Text is the file with at in the place of the value.
func (d SaidDoor) Text(at string) string {
	return d.Before + d.Says + d.Between + strings.ReplaceAll(d.Line, "%s", at) + d.After
}

// Without is the file without the value's line, and as the sandbox makes it if
// changed.
func (d SaidDoor) Without(changed bool) string {
	return strings.Replace(d.Before, "one", map[bool]string{true: "ten", false: "one"}[changed], 1) +
		map[bool]string{true: d.Else, false: d.Says}[changed] + d.Between + d.After
}

func (d SaidDoor) String() string { return fmt.Sprintf("%s in %s", d.Name, d.File) }
