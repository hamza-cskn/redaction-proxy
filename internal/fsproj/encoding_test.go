package fsproj

import (
	"bytes"
	"math/rand/v2"
	"strings"
	"testing"

	"redactproxy/internal/alarm"
	"redactproxy/internal/testkit"
)

// in returns the text s as a file in the encoding c has it.
func in(t testing.TB, c encoding, s string) string {
	t.Helper()
	b, ok := c.bytes(s)
	if !ok {
		t.Fatalf("%q has a letter that encoding %d doesn't have", s, c)
	}
	return string(b)
}

// every encoding a text can be in, by its name
var encodings = map[string]encoding{"UTF-8": encUTF8, "Windows-1254": encTurkish, "UTF-16LE": encUTF16LE, "UTF-16BE": encUTF16BE, "UTF-32LE": encUTF32LE, "UTF-32BE": encUTF32BE}

func randomBytes(n int, seed uint64) string {
	r := rand.New(rand.NewPCG(seed, seed))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.IntN(256))
	}
	return string(b)
}

// Whatever is in a file, its text gives it back byte for byte, in every
// encoding, and the rules get a text: UTF-8 with no NUL in it, which they mask
// what they found with.
func FuzzEncoding(f *testing.F) {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	for _, s := range []string{
		"", "\x00", "a", "\xff", string(all), "şifre=ĞÜŞİÖÇğüşıöç\r\n", "\xfeifre=\xd0\xdc\xde\xdd\r\n",
		"\U0010f0fe\U0010f000\U0010ffff\ufffd\ufeff", // the characters that bytes are escaped with
		"\x3f\xd8", "\x00\xd8\x00\xd8\x00\xdc", "\x00\xdc\x00\xd8a\x00", // halves of a surrogate pair
		"\xfc\xdb\xfe\xdc", "\xfe\xf0\x10\x00", "\x00\x00\x11\x00", "\x00\xd8\x00\x00", // those characters in UTF-16 and UTF-32, one behind the last, half a pair
		randomBytes(4099, 1),
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for name, c := range encodings {
			s := c.text(b)
			if !isText([]byte(s)) {
				t.Errorf("%s: not a text: %.80q", name, s)
			}
			if back, ok := c.bytes(s); !ok || !bytes.Equal(back, b) {
				t.Errorf("%s: %.80q comes back as %.80q", name, b, back)
			}
		}
	})
}

// What is read as a text, and in which encoding. The lines are from real files.
func TestWhatIsText(t *testing.T) {
	english := "# the settings of the shop\r\ndb.host=db\r\ndb.port=5432\r\n"
	turkish := "# Ayarlar: şifreyi değiştirmeyin, İğdır şubesi\ndb.port=5432\n"
	for name, c := range map[string]struct {
		content string
		want    encoding
	}{
		"UTF-8":                    {turkish, encUTF8},
		"UTF-8 behind its mark":    {"\ufeff" + turkish, encUTF8},
		"colors and form feeds":    {"\x1b[31mred\x1b[0m\f\n", encUTF8},
		"a letter in Latin-1":      {"typeMismatch.date=ung\xfcltiges Datum\n", encTurkish}, // spring-petclinic/spring-petclinic-rest
		"two bytes in a script":    {"ALIVE=\"\xa5\"\tDEAD=\"\xfe\"\n", encTurkish},         // valkey-io/valkey
		"a card in Latin-1":        {"VERSION:2.1\r\nFN:Andr\xe9 Mu\xf1oz\r\n", encTurkish}, // monicahq/monica
		"Turkish":                  {in(t, encTurkish, turkish), encTurkish},
		"a cut-off letter":         {turkish[:strings.Index(turkish, "ğ")+1], encUTF8},
		"a NUL in a string":        {"const v = ['a\\nb', 'a\x00b', 'héllo'];\n", encUTF8},                             // mariadb-corporation/mariadb-connector-nodejs, n8n-io/n8n
		"NULs in a dump":           {strings.Repeat("1,\"google.com\",\"Google\",\"\x00\x00\",\"Mac\"\n", 9), encUTF8}, // plausible/analytics
		"a script of PowerShell's": {in(t, encUTF16LE, "\ufeffparam([string]$Name)\r\n"), encUTF16LE},                  // sharkdp/bat
		"UTF-16BE":                 {in(t, encUTF16BE, "\ufeff"+turkish), encUTF16BE},
		"UTF-16LE without a mark":  {in(t, encUTF16LE, turkish), encUTF16LE},
		"UTF-16BE without a mark":  {in(t, encUTF16BE, turkish), encUTF16BE},
		"UTF-32LE":                 {in(t, encUTF32LE, "\ufeff"+turkish), encUTF32LE},
		"UTF-32BE without a mark":  {in(t, encUTF32BE, turkish), encUTF32BE},
		"Russian in UTF-16":        {in(t, encUTF16LE, "\ufeffпароль от базы: см. ниже, в самом конце\n"), encUTF16LE},
		"Russian in Windows-1251":  {"<title>\xcf\xf0\xe8\xe2\xe5\xf2</title>\n", encTurkish}, // miniflux/v2: other letters, the same bytes
		// A shell writes a byte per character behind the mark: read as UTF-16 this is Chinese, and nothing is found in it.
		"ASCII behind the mark of UTF-16": {"\xff\xfe" + english, encTurkish},

		"a PDF":            {"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n", encNone}, // Stirling-Tools/Stirling-PDF
		"a white picture":  {"BM header of it" + strings.Repeat("\xff", 4096), encNone},
		"a picture":        {"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01", encNone},
		"a key":            {randomBytes(64, 2), encNone}, // golang-jwt/jwt
		"a packed object":  {"x\x01+)JMU06a01000P\xd0+\xceH\xcc\xcbN-J\xccMe\x08\x12", encNone},
		"records of ASCII": {"\x31\x00\x00\x00\x02name\x00\x05\x00\x00\x00Bork\x00\x02id\x00\x03\x00\x00\x0012\x00\x00", encNone}, // bchavez/Bogus: BSON
	} {
		text, enc, ok := readText([]byte(c.content))
		if enc != c.want || ok != (c.want != encNone) {
			t.Errorf("%s: read as %d (%v), want %d", name, enc, ok, c.want)
		} else if ok && in(t, enc, text) != c.content {
			t.Errorf("%s: comes back as %.80q", name, in(t, enc, text))
		}
	}
}

// inAnyReading fails if secret stands in b in one of the encodings.
func inAnyReading(t *testing.T, b, where, secret string) {
	t.Helper()
	testkit.AssertNoLeak(t, b, where, secret)
	testkit.AssertNoLeak(t, strings.ReplaceAll(b, "\x00", ""), where+", without its NULs", secret)
}

// A text in another encoding than UTF-8 is read by the rules like any other. The
// sandbox gets it in that encoding with markers in it, and what it changes comes
// back in that, with the values and every byte that it didn't touch. Such a file
// was taken for a binary one, and its passwords were shown.
func TestTextInAnotherEncoding(t *testing.T) {
	pw, mail := testkit.Entropy(20, 9601), "ayse.yilmaz@corp-tools.io"
	const note = "Ayarlar: şifreyi değiştirmeyin, İğdır ĞÜÖÇ şubesi"
	files := map[string][2]string{ // the lines around, and what the sandbox puts first
		".env":             {"# " + note + "\nDB_PASSWORD=" + pw + "\nADMIN_MAIL=" + mail + "\nPORT=5432\n", "DB_HOST=db\n"},
		"app.properties":   {"# " + note + "\r\ndb.password=" + pw + "\r\nadmin.mail=" + mail + "\r\nport=5432\r\n", "db.host=db\r\n"},
		"config/db.yml":    {"# " + note + "\npassword: " + pw + "\nmail: " + mail + "\nport: 5432\n", "host: db\n"},
		"src/Settings.cs":  {"// " + note + "\nvar password = \"" + pw + "\";\nvar mail = \"" + mail + "\";\nvar port = 5432;\n", "var host = \"db\";\n"},
		"appsettings.json": {"{\n  \"Note\": \"" + note + "\",\n  \"Password\": \"" + pw + "\",\n  \"Mail\": \"" + mail + "\"\n}\n", "\n"},
	}
	for name, enc := range encodings {
		for _, mark := range []string{"", "\ufeff"} {
			if mark != "" && enc == encTurkish {
				continue
			}
			t.Run(name+map[bool]string{true: " with its mark"}[mark != ""], func(t *testing.T) {
				real := map[string]string{"plain.txt": in(t, enc, mark+note+"\n")}
				for f, c := range files {
					real[f] = in(t, enc, mark+c[0])
				}
				r := newRig(t, false, real)
				if got := r.readProj("plain.txt"); got != real["plain.txt"] {
					t.Errorf("without a value the sandbox gets %q", got)
				}
				for f, c := range files {
					seen := r.readProj(f)
					inAnyReading(t, seen, f, pw)
					inAnyReading(t, seen, f, mail)
					text := enc.text([]byte(seen))
					if testkit.Markers(text) == 0 || !strings.Contains(text, note) {
						t.Fatalf("%s: the sandbox gets %q", f, text)
					}
					// The marker moves with its line, and another line comes.
					edit := func(text string) string {
						lines := splitLines(strings.TrimPrefix(text, mark))
						lines[1], lines[2] = lines[2], lines[1]
						return mark + c[1] + strings.Join(lines, "")
					}
					r.sandboxWrite(f, in(t, enc, edit(text)))
					if got, want := r.readReal(f), in(t, enc, edit(mark+c[0])); got != want {
						t.Errorf("%s: the real file has\n%q\nwant\n%q", f, enc.text([]byte(got)), enc.text([]byte(want)))
					}
				}
				if ev := r.events(alarm.Notice); len(ev) > 0 {
					t.Errorf("events: %+v", ev)
				}
				r.relaunch(nil)
				for f := range files {
					inAnyReading(t, r.readProj(f), f+" in the next launch", pw)
				}
			})
		}
	}
}

// A value that a text in one encoding taught is known in one in another, and a
// new file goes to the disk in the encoding the sandbox wrote it in.
func TestValueInTwoEncodings(t *testing.T) {
	const pw = "gizliŞ1ğır4kapı"
	r := newRig(t, false, map[string]string{
		".env":      "DB_PASSWORD=" + pw + "\n",
		"notes.txt": in(t, encTurkish, "eski şifre "+pw+" idi\n"),
		"old.txt":   in(t, encUTF16LE, "\ufeffeski şifre "+pw+" idi\n"),
	})
	m := r.marker(pw)
	for f, enc := range map[string]encoding{"notes.txt": encTurkish, "old.txt": encUTF16LE} {
		if got := strings.TrimPrefix(enc.text([]byte(r.readProj(f))), "\ufeff"); got != "eski şifre "+m+" idi\n" {
			t.Errorf("%s: %q", f, got)
		}
	}
	for f, enc := range map[string]encoding{"a/.env": encTurkish, "b/.env": encUTF16LE, "c/.env": encUTF8} {
		text := "\ufeff# şube\nDB_PASSWORD="
		if enc == encTurkish {
			text = text[len("\ufeff"):]
		}
		r.sandboxWrite(f, in(t, enc, text+m+"\n"))
		if got, want := r.readReal(f), in(t, enc, text+pw+"\n"); got != want {
			t.Errorf("%s: %q, want %q", f, got, want)
		}
	}
}

// An old program's settings have the names of its passwords in Turkish: in
// Windows-1254, şifre is a byte of its own and "ifre". The name is read there too,
// and what the sandbox changes beside it comes back byte for byte.
func TestTurkishNameInEachEncoding(t *testing.T) {
	pw := testkit.Entropy(20, 9605)
	const before, after = "; Ayarlar, Iğdır şubesi\r\n[veritabanı]\r\nşifre = ", "\r\nport = 5432\r\n"
	for name, enc := range encodings {
		r := newRig(t, false, map[string]string{"ayarlar.ini": in(t, enc, before+pw+after)})
		m := r.marker(pw)
		if got, want := r.readProj("ayarlar.ini"), in(t, enc, before+m+after); got != want {
			t.Errorf("%s: the sandbox gets %q, want %q", name, got, want)
		}
		const more = "\r\nport = 5433\r\nkullanıcı = ayşe\r\n"
		r.sandboxWrite("ayarlar.ini", in(t, enc, before+m+more))
		if got, want := r.readReal("ayarlar.ini"), in(t, enc, before+pw+more); got != want {
			t.Errorf("%s: the real file has %q, want %q", name, got, want)
		}
	}
}

// The counter-test: what is no text is shown as it is, byte for byte, and with a
// known value in it not at all.
func TestBinaryIsNoText(t *testing.T) {
	pw := testkit.Entropy(20, 9602)
	files := map[string]string{".env": "SHOP_PASSWORD=" + pw + "\n"}
	for name, c := range map[string]string{
		"a.pdf": "%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Author (password: ", "a.bmp": "BM " + strings.Repeat("\xff", 4096) + " password: ",
		"a.png": "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x20tEXtpassword: ", "a.bin": randomBytes(300, 3) + "password: ",
	} {
		files[name], files["known."+name] = c+testkit.Entropy(20, 9603), c+pw
	}
	r := newRig(t, false, files)
	for f, c := range files {
		switch {
		case f == ".env":
		case strings.HasPrefix(f, "known."):
			if r.p.Withheld[f] == "" {
				t.Errorf("%s is in the projection: %.80q", f, r.readProj(f))
			}
		case r.readProj(f) != c:
			t.Errorf("%s: %.80q", f, r.readProj(f))
		}
	}
}

// Windows PowerShell adds a line to a file in UTF-16, whatever the others are in,
// and a shell on Linux adds a line of ASCII to a file in UTF-16. No encoding
// reads both. What has to be hidden is, or the file is withheld. Without such a
// thing it is shown as it is.
func TestTextInTwoEncodings(t *testing.T) {
	const env = "# the shop's\nPORT=5432\n"
	none := strings.Repeat("# nothing to see\r\n", 9)
	for name, c := range map[string]struct{ before, after string }{
		"UTF-16 behind a few lines":       {env, "\ufeffKEY\r\n"},
		"UTF-16 without a mark":           {env, "KEY\r\n"},
		"UTF-16 on an odd byte":           {env + "x", "KEY\r\n"},
		"UTF-16 behind many lines":        {strings.Repeat(env, 99), "KEY\r\n"},
		"UTF-16 behind half as many":      {strings.Repeat(env, 6), "KEY\r\n"},
		"UTF-16 behind Turkish":           {"# şube\n" + env, "KEY\r\n"},
		"ASCII before much UTF-16":        {"KEY\n", none},
		"ASCII before much, on an odd":    {"KEY\nx", none},
		"ASCII before Turkish in UTF-16":  {"KEY\n", strings.Repeat("# şifre değil, İğdır\r\n", 9)},
		"both have one":                   {"KEY\n" + env, "KEY\r\n"},
		"UTF-16 behind a line in Latin-1": {in(t, encTurkish, "# şube\n") + env, "KEY\r\n"},
	} {
		for _, wide := range []encoding{encUTF16LE, encUTF16BE} {
			pw := testkit.Entropy(20, 9604)
			with := func(line string) string {
				return strings.ReplaceAll(c.before, "KEY", line) + in(t, wide, strings.ReplaceAll(c.after, "KEY", line))
			}
			r := newRig(t, false, map[string]string{"a/.env": with("API_KEY=" + pw), "b/notes.txt": with("mode = slow")})
			if r.p.Withheld["a/.env"] == "" {
				inAnyReading(t, r.readProj("a/.env"), name, pw)
			}
			if r.p.Withheld["b/notes.txt"] != "" || r.readProj("b/notes.txt") != with("mode = slow") {
				t.Errorf("%s, %d: without a value: withheld (%q), or not as it is", name, wide, r.p.Withheld["b/notes.txt"])
			}
		}
	}
}

// An edit can bring in bytes that are none of the file's encoding: a letter in
// Latin-1, a NUL. The file was taken for a binary one then, and the markers in it
// were written over the values, which were nowhere on the disk any more. A marker
// is ASCII and stands between any bytes, so the value goes back in its place.
func TestEditWithOtherBytes(t *testing.T) {
	pw, word := testkit.Entropy(20, 9605), "gizliŞifre1ğ"
	env := "# şifre\nDB_PASSWORD=" + pw + "\nADMIN_PASSWORD=" + word + "\nADMIN_MAIL=ayse.yilmaz@corp-tools.io\nDB_HOST=10.20.30.44\nPORT=5432\n"
	key := "import os\nkey = \"\"\"" + bigKey(9000, 9606) + "\"\"\"\nport = 5432\n"
	add := func(b string) func(string) string { return func(s string) string { return s + b } }
	between := func(b string) func(string) string {
		return func(s string) string { return strings.Replace(s, "\nPORT", b+"\nPORT", 1) }
	}
	for name, c := range map[string]struct {
		file, real string
		edit       func(string) string
	}{
		"a letter in Latin-1":           {".env", env, add("NAME=caf\xe9\n")},
		"a letter behind a value":       {".env", env, between("\xe9")},
		"a NUL":                         {".env", env, add("X=\x00\n")},
		"control characters":            {".env", env, add("X=" + strings.Repeat("\x00\x01\xff", 200) + "\n")},
		"a picture behind it":           {".env", env, add(randomBytes(900, 4))},
		"the mark of UTF-16 before it":  {".env", env, func(s string) string { return "\xff\xfe" + s }},
		"cut in the middle of a letter": {".env", env, add("# \xc5")},
		"a long value, Latin-1":         {"a.py", key, add("name = 'caf\xe9'\n")},
		"a long value, a NUL":           {"a.py", key, add("name = '\x00'\n")},
		"a long value, much of it":      {"a.py", key, add(randomBytes(30000, 5))},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{c.file: c.real})
			seen := r.readProj(c.file)
			if !strings.Contains(seen, "__redacted_") || strings.Contains(seen, pw) || strings.Contains(seen, word) {
				t.Fatalf("the sandbox gets %.300q", seen)
			}
			r.sandboxWrite(c.file, c.edit(seen))
			if got, want := r.readReal(c.file), c.edit(c.real); got != want {
				t.Errorf("the real file has\n%.500q\nwant\n%.500q", got, want)
			}
			if ev := r.events(alarm.Notice); len(ev) > 0 {
				t.Errorf("events: %+v", ev)
			}
			// Another edit on top, as the first one left the file.
			r.sandboxWrite(c.file, "\n"+c.edit(seen))
			if got, want := r.readReal(c.file), "\n"+c.edit(c.real); got != want {
				t.Errorf("after the next edit the real file has\n%.500q", got)
			}
			r.relaunch(nil)
			if r.p.Withheld[c.file] == "" {
				testkit.AssertNoLeak(t, r.readProj(c.file), "the next launch", pw, word)
			}
		})
	}
}

// The sandbox writes a file in another encoding: it goes to the disk in that.
func TestEditChangesTheEncoding(t *testing.T) {
	word := "gizliŞifre1ğ"
	env := "# şube\nDB_PASSWORD=" + word + "\nPORT=5432\n"
	for name, was := range encodings {
		for other, is := range encodings {
			r := newRig(t, false, map[string]string{".env": in(t, was, env)})
			seen := was.text([]byte(r.readProj(".env")))
			r.sandboxWrite(".env", in(t, is, seen))
			if got, want := r.readReal(".env"), in(t, is, env); got != want || len(r.events(alarm.Notice)) > 0 {
				t.Errorf("%s to %s: the real file has %q, want %q; %+v", name, other, got, want, r.events(alarm.Notice))
			}
		}
	}
}

// What can't be put back is a conflict: the real file stays, and the sandbox's
// version is kept where the user is told of it.
func TestMarkerThatCannotBePutBack(t *testing.T) {
	pw := testkit.Entropy(20, 9607)
	env := "# şube\nDB_PASSWORD=" + pw + "\nPORT=5432\n"
	for name, c := range map[string]struct {
		real string
		edit func(t *testing.T, seen, m string) string
	}{
		"a line in UTF-16 with the marker, in UTF-8": {env, func(t *testing.T, seen, m string) string {
			return seen + in(t, encUTF16LE, "COPY="+m+"\r\n")
		}},
		"a line of ASCII with the marker, in UTF-16": {in(t, encUTF16LE, "\ufeff"+env), func(t *testing.T, seen, m string) string {
			return seen + "COPY=" + m + "\n"
		}},
		"the marker in UTF-16 in a file that is no text": {env, func(t *testing.T, seen, m string) string {
			return randomBytes(300, 9609) + in(t, encUTF16LE, "DB_PASSWORD="+m)
		}},
		"a value with a letter that the new encoding doesn't have": {strings.Replace(env, pw, "парол"+pw, 1), func(t *testing.T, seen, m string) string {
			return in(t, encTurkish, seen)
		}},
	} {
		r := newRig(t, false, map[string]string{".env": c.real})
		seen := r.readProj(".env")
		m := r.marker(strings.TrimSuffix(strings.SplitN(strings.TrimPrefix(encUTF8.text([]byte(strings.ReplaceAll(c.real, "\x00", ""))), "\ufeff"), "DB_PASSWORD=", 2)[1], "\nPORT=5432\n"))
		p1 := c.edit(t, seen, m)
		r.sandboxWrite(".env", p1)
		if got := r.readReal(".env"); got != c.real {
			t.Errorf("%s: the real file has %q", name, got)
		}
		if kept, ev := r.setAside(".env"), r.events(alarm.Notice); len(kept) != 1 || kept[0] != p1 || len(ev) != 1 || ev[0].Path != ".env" {
			t.Errorf("%s: kept %q, events %+v", name, kept, ev)
		}
		if got := r.readProj(".env"); got != seen {
			t.Errorf("%s: the sandbox has %q", name, got)
		}
		// The same in a new file: nothing to lose, but nothing half done either.
		r.sandboxWrite("new.txt", p1)
		r.sync()
		if ev := r.events(alarm.Notice); len(ev) != 2 || ev[1].Path != "new.txt" {
			t.Errorf("%s: a new file: events %+v", name, ev)
		}
	}
}

// A keystore in the workspace goes to the sandbox as it is, with the keys in it,
// while a mounted one is replaced as a whole (internal/scrub). Its password is most
// often in a file beside it, and is hidden there.
func TestKeystoreInTheWorkspace(t *testing.T) {
	store := "\xfe\xed\xfe\xed\x00\x00\x00\x02\x00\x00\x00\x01" + randomBytes(900, 9610)
	r := newRig(t, false, map[string]string{"release.jks": store, "client.p12": "\x30\x82\x04\x00" + randomBytes(900, 9611)})
	for _, f := range []string{"release.jks", "client.p12"} {
		testkit.Check(t, testkit.Leak, r.p.byReal[f] == nil || r.readProj(f) != r.readReal(f), "the sandbox has %s as it is", f)
	}
}

// A binary file that the sandbox writes can have a marker in it, an archive of
// what it sees, say. There it stays, as a changed length breaks the file, and
// the user is told.
func TestMarkerInABinaryFile(t *testing.T) {
	pw := testkit.Entropy(20, 9608)
	r := newRig(t, false, map[string]string{".env": "DB_PASSWORD=" + pw + "\n", "old.bin": randomBytes(300, 6)})
	m := r.marker(pw)
	for i, f := range []string{"new.bin", "old.bin"} {
		packed := randomBytes(300, 7) + in(t, encUTF16LE, "DB_PASSWORD="+m)
		r.sandboxWrite(f, packed)
		if r.readReal(f) != packed {
			t.Errorf("%s was not written", f)
		}
		if ev := r.events(alarm.Notice); len(ev) != i+1 || ev[i].Path != f || !strings.Contains(ev[i].Kind, "binary") {
			t.Errorf("%s: events %+v", f, ev)
		}
	}
	// The counter-test: a value in clear in one doesn't go to the disk.
	r.sandboxWrite("leak.bin", randomBytes(300, 8)+pw)
	if _, err := r.p.real.Lstat("leak.bin"); err == nil {
		t.Error("a file with the value in clear was written")
	}
	// And a text that becomes a picture is one.
	r.sandboxWrite(".env", randomBytes(300, 9))
	if r.readReal(".env") != randomBytes(300, 9) {
		t.Error("a new picture was not written")
	}
}

// The next projection may read a changed file as another encoding, and what was a
// word there is a part of one. It is asked before the file is written.
func TestHiddenAsTheNextLaunchReadsIt(t *testing.T) {
	const word = "sunshine"
	for _, b := range []string{"\xe9", "\xfe", "\x00", "x\x00"} {
		r := newRig(t, false, map[string]string{"a.yml": "db:\n  password: " + word + "\nport: 5432\n"})
		m := r.marker(word)
		r.sandboxWrite("a.yml", "db:\n  password: "+m+"\nport: 5432\nnote "+m+b+" of it, and "+b+m+" too\n")
		r.relaunch(nil)
		if r.p.Withheld["a.yml"] == "" && strings.Contains(r.readProj("a.yml"), word) {
			t.Errorf("%q beside it: the sandbox reads %q", b, r.readProj("a.yml"))
		}
	}
}

// spoiled is what a program writes that read b as UTF-8.
func spoiled(b string) string { return string([]rune(b)) }

// An agent's tools read any file as UTF-8 and write all of it when they change a
// line. In a file in Windows-1254 every Turkish letter would be lost to the user.
func TestToolThatReadsUTF8(t *testing.T) {
	pw := testkit.Entropy(20, 9609)
	const head, tail = "# Ayarlar: şifreyi değiştirmeyin\n# şube: İğdır\n", "# şube: Şırnak\nad=Çağrı\nport=5432\nsoyad=Öğüt\n"
	text := head + "db.password=" + pw + "\n" + tail
	latin := func(s string) string { return in(t, encTurkish, s) }
	for name, c := range map[string]struct {
		real string
		edit func(seen string) string // of what the program read
		want string
	}{
		"nothing":      {latin(text), func(s string) string { return s }, latin(text)},
		"a line":       {latin(text), func(s string) string { return swap(t, s, "port=5432", "port=5433") }, latin(swap(t, text, "port=5432", "port=5433"))},
		"a line more":  {latin(text), func(s string) string { return swap(t, s, "port=", "db=şube\nport=") }, latin(swap(t, text, "port=", "db=şube\nport="))},
		"a line less":  {latin(text), func(s string) string { return swap(t, s, spoiled(latin("# şube: İğdır\n")), "") }, latin(swap(t, text, "# şube: İğdır\n", ""))},
		"a line moved": {latin(text), func(s string) string { return "port=5432\n" + swap(t, s, "port=5432\n", "") }, latin("port=5432\n" + swap(t, text, "port=5432\n", ""))},
		"beside a letter": {latin(text), func(s string) string { return swap(t, s, "ad=\ufffda", "ad= \ufffda") },
			latin(swap(t, text, "ad=Ça", "ad= Ça"))},
		"another letter":           {latin(text), func(s string) string { return swap(t, s, "port=5432", "yol=çığ→") }, latin(swap(t, text, "port=5432", "yol=çığ")[:0]) + strings.Replace(latin(swap(t, text, "port=5432", "yol=çığ@")), "@", "→", 1)},
		"UTF-8 with a bad byte":    {"# şube\n" + "x=\xfe\ndb.password=" + pw + "\nport=5432\n", func(s string) string { return swap(t, s, "port=5432", "port=ş") }, "# şube\nx=\xfe\ndb.password=" + pw + "\nport=ş\n"},
		"what it can't know again": {latin(text), func(s string) string { return swap(t, s, "ad=\ufffda\ufffdr\ufffd", "ad=A\ufffdB") }, strings.Replace(latin(swap(t, text, "ad=Çağrı", "ad=A@B")), "@", "\ufffd", 1)},
	} {
		r := newRig(t, false, map[string]string{"app.properties": c.real})
		r.sandboxWrite("app.properties", c.edit(spoiled(r.readProj("app.properties"))))
		if got := r.readReal("app.properties"); got != c.want {
			t.Errorf("%s: the real file has\n%q\nwant\n%q", name, got, c.want)
		}
		if ev := r.events(alarm.Notice); len(ev) > 0 {
			t.Errorf("%s: events %+v", name, ev)
		}
	}
}
