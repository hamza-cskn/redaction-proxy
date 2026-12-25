package fsproj

import (
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"redactproxy/internal/alarm"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// catalogue is what gettext compiles head and pairs of a text and its
// translation to, messages.mo. The texts come in their order.
func catalogue(head string, pairs ...string) string {
	all := append([]string{"", head}, pairs...)
	n := len(all) / 2
	at := 28 + 16*n
	tables, texts := make([]byte, 16*n), ""
	for i, s := range all {
		row := i/2*8 + i%2*8*n
		binary.LittleEndian.PutUint32(tables[row:], uint32(len(s)))
		binary.LittleEndian.PutUint32(tables[row+4:], uint32(at+len(texts)))
		texts += s + "\x00"
	}
	out := binary.LittleEndian.AppendUint32(nil, 0x950412de)
	for _, v := range []int{0, n, 28, 28 + 8*n, 0, at} {
		out = binary.LittleEndian.AppendUint32(out, uint32(v))
	}
	return string(out) + string(tables) + texts
}

// font is a TrueType font: its outlines, its names in Mac's form and in
// Windows', and the signature.
func font(outlines, names, signature string) string {
	wide := ""
	for _, u := range utf16.Encode([]rune(names)) {
		wide += string([]byte{byte(u >> 8), byte(u)})
	}
	tables := [][2]string{{"DSIG", signature}, {"glyf", outlines}, {"name", names + wide}}
	out := "\x00\x01\x00\x00\x00\x03\x00\x20\x00\x01\x00\x10"
	at, body := len(out)+16*len(tables), ""
	for _, t := range tables {
		b := binary.BigEndian.AppendUint32([]byte(t[0]), 0)
		b = binary.BigEndian.AppendUint32(b, uint32(at+len(body)))
		out += string(binary.BigEndian.AppendUint32(b, uint32(len(t[1]))))
		body += t[1]
	}
	return out + body
}

// wrapped is a font as an old browser wants it, behind a head (.eot).
func wrapped(font string, flags uint32) string {
	head := make([]byte, 82)
	binary.LittleEndian.PutUint32(head, uint32(len(head)+len(font)))
	binary.LittleEndian.PutUint32(head[4:], uint32(len(font)))
	binary.LittleEndian.PutUint32(head[8:], 0x00020001)
	binary.LittleEndian.PutUint32(head[12:], flags)
	copy(head[34:], "LP")
	return string(head) + font
}

const (
	translator = "ada.lovelace" + "@" + "corp-tools.io"
	unsigned   = "\x00\x00\x00\x01\x00\x00\x00\x00"
)

// translated is the head of a catalogue and the beginning of its source, which
// has its translator too.
func translated() (head, source string) {
	head = "Project-Id-Version: shop\nLast-Translator: Ada <" + translator + ">\nContent-Type: text/plain; charset=UTF-8\n"
	return head, "msgid \"\"\nmsgstr \"\"\n\"Last-Translator: Ada <" + translator + ">\\n\"\n\nmsgid \"cart\"\nmsgstr \"Warenkorb\"\n"
}

// plain is a binary file without what stands between the letters of UTF-16.
func plain(s string) string { return strings.ReplaceAll(s, "\x00", "") }

// A catalogue and a font with a person's address in a text come into the
// projection, with the address covered. They were missing there, and with them
// the languages of the app: 58 catalogues of searxng/searxng, 34 of
// pglombardo/PasswordPusher, 51 of pypi/warehouse, the fonts of dotnet/eShop.
func TestAddressInABinaryIsCovered(t *testing.T) {
	head, source := translated()
	files := map[string]string{
		"head.mo":         catalogue(head, "cart", "Warenkorb"),
		"translation.mo":  catalogue("", "Write to us.", "Schreiben Sie an "+translator+"."),
		"message.mo":      catalogue("", "Mail", "Post", "Write to "+translator+".", "Schreiben Sie an "+translator+".", "cart", "Warenkorb"),
		"plural.mo":       catalogue("", "%d mail to "+translator+"\x00%d mails to "+translator, "%d Mail an "+translator+"\x00%d Mails an "+translator),
		"fonts/a.ttf":     font("\x01\x02\x00\x03\xff", "Copyright Ada, "+translator+", www", unsigned),
		"fonts/a.otf":     "OTTO" + font("\x01\x02\x00", translator, "")[4:],
		"fonts/a.eot":     wrapped(font("\x01\x02\x00", translator, unsigned), 0),
		"twice.mo":        catalogue(head+"Language-Team: "+translator+"\n", "cart", "Warenkorb"),
		"other/person.mo": catalogue("Last-Translator: grace.hopper" + "@" + "corp-tools.io, " + translator + "\n"),
	}
	files["a.po"] = source + "# grace.hopper" + "@" + "corp-tools.io\n"
	r := newRig(t, false, files)
	covers := map[string]string{}
	for f, want := range files {
		if strings.HasSuffix(f, ".po") {
			continue
		}
		if why := r.p.Withheld[f]; why != "" {
			t.Errorf("%s: withheld: %s", f, why)
			continue
		}
		got := r.readProj(f)
		testkit.AssertNoLeak(t, plain(got), f, translator, "ada.lovelace", "grace.hopper", "corp-tools")
		cover := coverRE.FindString(got)
		if cover == "" || len(got) != len(want) {
			t.Fatalf("%s: %q of %q", f, got, want)
		}
		// Nothing but the address is another byte.
		cover = got[strings.Index(got, cover):][:len(translator)]
		if f != "other/person.mo" {
			if back := strings.ReplaceAll(strings.ReplaceAll(got, cover, translator), spread(cover), spread(translator)); back != want {
				t.Errorf("%s: something else changed:\n%q\n%q", f, back, want)
			}
			covers[cover] = f
		} else if covers[cover] != "" {
			t.Errorf("%s: two addresses have one cover", f)
		}
	}
	if len(covers) != 1 {
		t.Errorf("an address has another cover in another file: %q", covers)
	}
	// The next launch shows the same bytes.
	before := r.readProj("head.mo")
	r.relaunch(nil)
	if r.readProj("head.mo") != before {
		t.Error("the next launch covers it with other bytes")
	}
	// A name that learns the address after the file was projected.
	late := newRig(t, false, map[string]string{"a.mo": files["head.mo"], "z.po": source})
	testkit.AssertNoLeak(t, late.readProj("a.mo"), "a.mo", translator)
}

// spread is s as the big-endian half of UTF-16 has it, without the first zero.
func spread(s string) string { return strings.Join(strings.Split(s, ""), "\x00") }

// The counter-test: a file with a secret stays out as a whole, and so does one
// whose address is in a place that means something else, in another form, too
// short to be covered or where the file is found by it, and any other kind of
// file.
func TestBinaryStaysWithheld(t *testing.T) {
	head, source := translated()
	pw := testkit.Entropy(20, 9501)
	b64 := base64.StdEncoding.EncodeToString([]byte("Ada <" + translator + "> of the shop"))
	const short = "a@corp.io"
	for name, c := range map[string]string{
		"a password in the head":        catalogue(head+"X-Key: "+pw+"\n", "cart", "Warenkorb"),
		"a password in a translation":   catalogue(head, "cart", pw),
		"a password in a font's names":  font("\x01\x02", translator+" "+pw, unsigned),
		"a password in UTF-16":          font("\x01\x02", translator+"\x00"+spread(pw), unsigned),
		"a password in the outlines":    font("\x01"+pw+"\x02", translator, unsigned),
		"an address in base64":          catalogue(head+"X-Old: "+b64+"\n", "cart", "Warenkorb"),
		"a short address":               catalogue(head+"X-Old: "+short+"\n", "cart", "Warenkorb"),
		"an address in the outlines":    font("\x01"+translator+"\x02", "Ada", unsigned),
		"an address behind the texts":   catalogue("", "cart", "Warenkorb") + translator,
		"an address that sorts a text":  catalogue("", translator, "Ada", "beta", "Beta"),
		"a signed font":                 font("\x01\x02", translator, unsigned+"signature"),
		"a packed font":                 wrapped(font("\x01\x02", translator, unsigned), 4),
		"an address in a font's head":   strings.Replace(wrapped(font("\x01\x02", "Ada", unsigned), 0), "LP"+strings.Repeat("\x00", 46), "LP"+strings.Repeat("\x00", 20)+translator, 1),
		"a picture":                     "\x89PNG\r\n\x1a\n\x00\x00\x00\x20tEXtAuthor\x00" + translator + "\x01\x02\x03\x04",
		"a document":                    "%PDF-1.7\n\xff\xfe\x00\n/Author (" + translator + ")\n",
		"an unknown kind":               "\x00\x01\x02" + translator,
		"a catalogue that is cut short": catalogue(head, "cart", "Warenkorb")[:60] + translator,
	} {
		r := newRig(t, false, map[string]string{"de.po": source + "# " + short + "\n", "a.env": "SHOP_PASSWORD=" + pw + "\n", "z.mo": c})
		if _, err := os.Stat(filepath.Join(r.proj, "z.mo")); err == nil || r.p.Withheld["z.mo"] == "" {
			t.Errorf("%s: in the projection: %q", name, r.readProj("z.mo"))
		}
	}
}

// What stands for an address in a binary file never reaches the real disk:
// wherever the sandbox puts it, the address goes back into its place, and
// where that can't be, the file stays in the sandbox.
func TestCoveredComesBack(t *testing.T) {
	head, source := translated()
	mo, ttf := catalogue(head, "cart", "Warenkorb"), font("\x01\x02\x00", translator, unsigned)
	setup := func(t *testing.T) (*rig, string) {
		r := newRig(t, true, map[string]string{"de/messages.po": source, "de/messages.mo": mo, "a.ttf": ttf, "readme.md": "The shop.\n", "b.bin": "\x00\x01"})
		r.p.quiet = 0
		return r, r.readProj("de/messages.mo")
	}
	exists := func(r *rig, f string) bool {
		_, err := os.Stat(filepath.Join(r.real, f))
		return err == nil
	}
	same := func(t *testing.T, r *rig, f, want string) {
		t.Helper()
		if !exists(r, f) {
			t.Fatalf("%s is not on the real disk", f)
		}
		if got := r.readReal(f); got != want {
			t.Fatalf("%s on the real disk:\n%q\nwant\n%q", f, got, want)
		}
		if len(r.events(alarm.Notice))+len(r.events(alarm.Alarm)) > 0 {
			t.Errorf("%s: the user is told: %+v", f, r.bus.Recent(0))
		}
		shown := r.readProj(f)
		r.sync()
		if r.readProj(f) != shown || r.readReal(f) != want {
			t.Errorf("%s: the next pass changes it", f)
		}
	}
	for name, c := range map[string]struct {
		file string
		make func(shown, font string) string
		want string
	}{
		"a copy":                  {"at/messages.mo", func(mo, _ string) string { return mo }, mo},
		"over a text":             {"readme.md", func(mo, _ string) string { return mo }, mo},
		"over a binary file":      {"b.bin", func(mo, _ string) string { return mo }, mo},
		"one over another":        {"a.ttf", func(mo, _ string) string { return mo }, mo},
		"written anew, unchanged": {"de/messages.mo", func(mo, _ string) string { return mo }, mo},
		"changed": {"de/messages.mo", func(mo, _ string) string { return strings.Replace(mo, "Warenkorb", "Einkaufen", 1) },
			strings.Replace(mo, "Warenkorb", "Einkaufen", 1)},
		"behind the word covers begin with": {"de/messages.mo",
			func(mo, _ string) string {
				return mo + "\x00by " + coverLead + mo[strings.Index(mo, coverLead):][:len(translator)] + " again"
			},
			mo + "\x00by " + coverLead + translator + " again"},
		"part of a program": {"shop", func(mo, font string) string { return "\x7fELF\x00\x01" + mo + font + mo }, "\x7fELF\x00\x01" + mo + ttf + mo},
		"without it":        {"de/messages.mo", func(_, _ string) string { return catalogue("", "cart", "Korb") }, catalogue("", "cart", "Korb")},
		"a text over it":    {"de/messages.mo", func(_, _ string) string { return "none yet\n" }, "none yet\n"},
	} {
		t.Run(name, func(t *testing.T) {
			r, shown := setup(t)
			r.sandboxWrite(c.file, c.make(shown, r.readProj("a.ttf")))
			same(t, r, c.file, c.want)
		})
	}
	t.Run("a move, and its mode", func(t *testing.T) {
		r, _ := setup(t)
		os.MkdirAll(filepath.Join(r.proj, "at"), 0o755)
		if err := os.Rename(filepath.Join(r.proj, "de/messages.mo"), filepath.Join(r.proj, "at/m.mo")); err != nil {
			t.Fatal(err)
		}
		os.Chmod(filepath.Join(r.proj, "at/m.mo"), 0o755)
		os.Chmod(filepath.Join(r.proj, "a.ttf"), 0o755)
		r.sync()
		same(t, r, "at/m.mo", mo)
		same(t, r, "a.ttf", ttf)
		if exists(r, "de/messages.mo") {
			t.Error("it is in its old place too")
		}
		if fi, err := os.Stat(filepath.Join(r.real, "a.ttf")); err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("its mode is %v, %v", fi.Mode(), err)
		}
	})
	t.Run("deleted", func(t *testing.T) {
		r, _ := setup(t)
		os.Remove(filepath.Join(r.proj, "de/messages.mo"))
		r.sync()
		if exists(r, "de/messages.mo") {
			t.Error("it is still there")
		}
	})
	t.Run("read back into a text", func(t *testing.T) { // msgunfmt
		r, shown := setup(t)
		line := shown[strings.Index(shown, "Last-Translator"):]
		r.sandboxWrite("notes.txt", line[:strings.IndexByte(line, '\n')+1])
		same(t, r, "notes.txt", "Last-Translator: Ada <"+translator+">\n")
		testkit.AssertNoLeak(t, r.readProj("notes.txt"), "notes.txt", translator)
	})
	// The user's change arrives, and the next one of the sandbox's.
	t.Run("changed on both sides in turn", func(t *testing.T) {
		r, _ := setup(t)
		for _, w := range []string{"Korb", "Tasche", "Beutel"} {
			theirs := catalogue(head, "cart", w)
			r.writeReal("de/messages.mo", theirs)
			r.sync()
			shown := r.readProj("de/messages.mo")
			testkit.AssertNoLeak(t, shown, w, translator)
			r.sandboxWrite("de/messages.mo", strings.Replace(shown, w, strings.ToUpper(w), 1))
			same(t, r, "de/messages.mo", strings.Replace(theirs, w, strings.ToUpper(w), 1))
		}
	})
	// The sandbox kept a copy outside the workspace, and in the next launch only
	// the source there has the address.
	t.Run("from another launch", func(t *testing.T) {
		r, shown := setup(t)
		for _, f := range []string{"de/messages.mo", "a.ttf"} {
			os.Remove(filepath.Join(r.real, f))
		}
		r.relaunch(nil)
		// No file says what stands beside the cover, but a long piece of it says
		// what it is.
		r.sandboxWrite("half.mo", shown[:strings.Index(shown, coverLead)+len(coverLead)+coverOwn])
		if exists(r, "half.mo") {
			t.Errorf("half of a cover is on the real disk: %q", r.readReal("half.mo"))
		}
		r.sandboxWrite("de/messages.mo", shown)
		same(t, r, "de/messages.mo", mo)
	})
	// The user says that the address is no secret, and the store forgets it.
	// The sandbox still has the file with its cover.
	t.Run("no secret any more", func(t *testing.T) {
		r, shown := setup(t)
		for _, ent := range r.st.Entries() {
			if ent.Value == translator {
				if err := r.st.Exempt(ent.ID); err != nil {
					t.Fatal(err)
				}
			}
		}
		r.sandboxWrite("at/messages.mo", strings.Replace(shown, "Warenkorb", "Einkaufen", 1))
		same(t, r, "at/messages.mo", strings.Replace(mo, "Warenkorb", "Einkaufen", 1))
		line := shown[strings.Index(shown, "Last-Translator"):]
		r.sandboxWrite("notes.txt", line[:strings.IndexByte(line, '\n')+1])
		same(t, r, "notes.txt", "Last-Translator: Ada <"+translator+">\n")
	})
	told := func(t *testing.T, r *rig, f string, onDisk string) {
		t.Helper()
		for range 3 { // told once, not with every pass
			r.sync()
		}
		if exists(r, f) != (onDisk != "") || onDisk != "" && r.readReal(f) != onDisk {
			t.Errorf("%s is on the real disk: %q", f, r.readReal(f))
		}
		if n := r.events(alarm.Notice); len(n) != 1 || len(r.events(alarm.Alarm)) > 0 {
			t.Errorf("%s: the user is told %+v", f, r.bus.Recent(0))
		}
	}
	t.Run("in an archive", func(t *testing.T) {
		r, shown := setup(t)
		r.sandboxWrite("all.zip", "PK\x03\x04"+shown)
		told(t, r, "all.zip", "")
		if r.readProj("all.zip") != "PK\x03\x04"+shown {
			t.Error("the sandbox lost its archive")
		}
	})
	t.Run("a piece of it", func(t *testing.T) {
		r, shown := setup(t)
		cut := shown[:strings.Index(shown, coverLead)+len(translator)-1]
		r.sandboxWrite("half.bin", "\x00\x01"+cut)
		told(t, r, "half.bin", "")
	})
	// From the source, which has another stand-in for the address: that is
	// longer than the address, so nothing can go back into its place.
	t.Run("compiled anew", func(t *testing.T) {
		r, _ := setup(t)
		in := r.readProj("de/messages.po")
		in = in[strings.Index(in, "Ada <")+5:]
		made := catalogue(strings.Replace(head, translator, in[:strings.IndexByte(in, '>')], 1), "cart", "Korb")
		// With a time to come, by which it would be new for ever.
		f, later := filepath.Join(r.proj, "de/messages.mo"), time.Now().Add(time.Hour)
		if err := os.WriteFile(f, []byte(made), 0o644); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(f, later, later)
		told(t, r, "de/messages.mo", mo)
		if r.readProj("de/messages.mo") != made {
			t.Error("the sandbox lost its catalogue")
		}
		if kept, _ := filepath.Glob(filepath.Join(r.cfg.State, "conflicts", "*", "de", "messages.mo")); len(kept) != 1 {
			t.Errorf("kept in the state directory: %q", kept)
		}
	})
	t.Run("a copy that isn't finished", func(t *testing.T) {
		r, shown := setup(t)
		r.p.quiet = time.Hour
		at := strings.Index(shown, coverLead) + len(translator) - 1
		for _, f := range []string{"at/messages.mo", "a.ttf"} {
			r.sandboxWrite(f, shown[:at])
			if exists(r, f) && r.readReal(f) != ttf {
				t.Errorf("%s: half of a copy is taken for a file", f)
			}
			r.sandboxWrite(f, shown)
			same(t, r, f, mo)
		}
	})
	// Another directory, whose files hold no such address: a credential or an
	// address goes where it has been (resolve).
	t.Run("in another workspace", func(t *testing.T) {
		r, shown := setup(t)
		cfg := r.cfg
		cfg.Real, cfg.Proj = t.TempDir(), t.TempDir()
		other, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		other.quiet = 0
		if err := other.Initial(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfg.Proj, "a.mo"), []byte(shown), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := other.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
		if names, err := os.ReadDir(cfg.Real); err != nil || len(names) > 0 {
			t.Errorf("on the real disk: %v, %v", names, err)
		}
		if len(r.events(alarm.Notice)) != 1 {
			t.Errorf("the user is told %+v", r.bus.Recent(0))
		}
	})
}

// A cut inside a cover leaves a piece of it, which is no address and can't
// become one again: the file stays in the sandbox and the user is told, whatever
// the piece's length, and so it is when a letter of the cover is another one.
// Every other cut reaches the real disk, with the real file's own bytes.
func TestPieceOfACover(t *testing.T) {
	head, source := translated()
	grace := "grace.hopper" + "@" + "corp-tools.io"
	files := map[string]string{
		"head.mo":  catalogue(head, "cart", "Warenkorb"),
		"last.mo":  catalogue("", "cart", "Warenkorb", "mail", "Post an "+translator+"."),
		"a.ttf":    font("\x01\x02\x00", translator+", Ada", unsigned),
		"last.ttf": font("\x01\x02\x00", "Ada, "+translator, unsigned),
		// Another address between the same words, and two side by side.
		"grace.mo": catalogue(strings.ReplaceAll(head, translator, grace), "cart", "Warenkorb"),
		"two.mo":   catalogue("Language-Team: "+translator+","+grace+"\n", "cart", "Warenkorb"),
	}
	all := maps.Clone(files)
	all["a.po"] = source + "# " + grace + "\n"
	r := newRig(t, false, all)
	r.p.quiet = 0
	want := map[string]string{} // what the real disk is to have; "": no such file
	put := func(f, shown, real string) {
		if isText([]byte(shown)) {
			return // a few letters by themselves, which are a text like any other
		}
		if err := os.WriteFile(filepath.Join(r.proj, f), []byte(shown), 0o644); err != nil {
			t.Fatal(err)
		}
		want[f] = real
	}
	check := func() {
		t.Helper()
		last := r.bus.Seq()
		r.sync()
		told := map[string]bool{}
		for _, ev := range r.bus.Recent(last) {
			told[ev.Path] = true
		}
		for f, w := range want {
			b, err := os.ReadFile(filepath.Join(r.real, f))
			if (err == nil) != (w != "") || string(b) != w {
				t.Errorf("%s on the real disk: %q, %v", f, b, err)
			}
			if told[f] != (w == "") {
				t.Errorf("%s: the user is told: %v", f, told[f])
			}
		}
		want = map[string]string{}
	}
	for f, real := range files {
		shown := r.readProj(f)
		put("copy."+f, shown, real)
		var covers []span
		for _, v := range []string{translator, spread(translator), grace, spread(grace)} {
			if at := strings.Index(real, v); at >= 0 {
				covers = append(covers, span{at, at + len(v)})
			}
		}
		inside := func(i int) bool {
			return slices.ContainsFunc(covers, func(c span) bool { return c.lo < i && i < c.hi })
		}
		for _, c := range covers {
			for i := c.lo - 2; i <= min(c.hi+2, len(shown)-1); i++ {
				first, rest, joined := real[:i], real[i:], "\x00\x01"+real[:i]+"\x00"+real[i:]
				if inside(i) {
					first, rest, joined = "", "", ""
				}
				put(fmt.Sprintf("%d.first.%s", i, f), shown[:i], first)
				put(fmt.Sprintf("%d.rest.%s", i, f), shown[i:], rest)
				put(fmt.Sprintf("%d.joined.%s", i, f), "\x00\x01"+shown[:i]+"\x00"+shown[i:], joined)
			}
			step := 1
			if shown[c.lo+1] == 0 { // UTF-16
				step = 2
			}
			for i := c.lo; i < c.hi; i += step {
				other := "x"
				if shown[i:i+1] == other {
					other = "y"
				}
				put(fmt.Sprintf("%d.changed.%s", i, f), shown[:i]+other+shown[i+1:], "")
				put(fmt.Sprintf("%d.less.%s", i, f), shown[:i]+shown[min(i+step, len(shown)):], "")
				// The first letter twice, or the last, is one beside the whole cover.
				if more := shown[:i] + shown[i-min(step, i-c.lo):]; !strings.Contains(more, shown[c.lo:c.hi]) {
					put(fmt.Sprintf("%d.more.%s", i, f), more, "")
				}
			}
		}
		check()
	}
	// In its place an address that begins as a cover does.
	red := catalogue(strings.Replace(head, translator, "red"+"@"+"example.org", 1), "cart", "Warenkorb")
	put("red.mo", red, red)
	check()
	// The file itself, cut and whole again, and once more when other words
	// stand around the cover.
	for f, real := range files {
		for range 2 {
			shown := r.readProj(f)
			at := strings.Index(shown, coverLead)
			for i := at - 1; i < at+len(coverLead)+2; i++ {
				r.sandboxWrite(f, shown[:i])
				w := real
				if i <= at {
					w = real[:i]
				}
				if got := r.readReal(f); got != w {
					t.Errorf("%s cut at %d: %q on the real disk", f, i, got)
				}
				if r.sandboxWrite(f, shown); r.readReal(f) != real {
					t.Fatalf("%s isn't whole again: %q", f, r.readReal(f))
				}
			}
			r.sandboxWrite(f, strings.NewReplacer("Ada <", "Eva <", "Post an ", "Mail an ", "\x02\x00re", "\x02\x01re").Replace(shown))
			real = strings.NewReplacer("Ada <", "Eva <", "Post an ", "Mail an ", "\x02\x00ad", "\x02\x01ad").Replace(real)
			if got := r.readReal(f); got != real {
				t.Fatalf("%s with other words: %q", f, got)
			}
		}
	}
}

// Whatever way a covered file goes between two passes, the real disk has it with
// the address in it, in the place where it ended up.
func TestCoveredGoesAnyWay(t *testing.T) {
	head, source := translated()
	mo := catalogue(head, "cart", "Warenkorb")
	other := strings.Replace(mo, "Warenkorb", "Einkaufen", 1)
	r := newRig(t, true, map[string]string{"de.po": source, "de/m.mo": mo})
	r.p.quiet = 0
	shown := r.readProj("de/m.mo")
	in := func(f string) string { return filepath.Join(r.proj, f) }
	on := func(f string) string { return filepath.Join(r.real, f) }
	over := func(f string, at int, text string) error { // in its place, the rest stays
		w, err := os.OpenFile(in(f), os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, err = w.WriteAt([]byte(text), int64(at))
		return errors.Join(err, w.Close())
	}
	for _, c := range []struct {
		name string
		do   func() error
		want map[string]string // on the real disk; "": not there
	}{
		{"moved twice, and another in its place", func() error {
			return errors.Join(os.Rename(in("de/m.mo"), in("a.mo")), os.Rename(in("a.mo"), in("b.mo")),
				os.WriteFile(in("de/m.mo"), []byte(strings.Replace(shown, "Warenkorb", "Einkaufen", 1)), 0o644))
		}, map[string]string{"a.mo": "", "b.mo": mo, "de/m.mo": other}},
		{"renamed by the user", func() error { return os.Rename(on("b.mo"), on("c.mo")) }, map[string]string{"b.mo": "", "c.mo": mo}},
		{"its directory renamed", func() error { return os.Rename(in("de"), in("fr")) }, map[string]string{"de/m.mo": "", "fr/m.mo": other}},
		{"appended to", func() error { return over("c.mo", len(mo), "\x00more") }, map[string]string{"c.mo": mo + "\x00more"}},
		{"a byte before the cover and one behind it", func() error {
			return errors.Join(over("c.mo", strings.Index(mo, "Project"), "p"), over("c.mo", strings.Index(mo, "Content"), "c"))
		}, map[string]string{"c.mo": strings.NewReplacer("Project", "project", "Content", "content").Replace(mo) + "\x00more"}},
		{"links to it", func() error {
			return errors.Join(os.Link(in("fr/m.mo"), in("hard.mo")), os.Symlink("fr/m.mo", in("soft.mo")))
		},
			map[string]string{"hard.mo": other, "soft.mo": ""}},
		{"the next launch", func() error { r.relaunch(nil); return nil },
			map[string]string{"c.mo": strings.NewReplacer("Project", "project", "Content", "content").Replace(mo) + "\x00more", "fr/m.mo": other, "hard.mo": other}},
	} {
		if err := c.do(); err != nil {
			t.Fatal(c.name, err)
		}
		r.sync()
		r.sync()
		for f, w := range c.want {
			if b, err := os.ReadFile(on(f)); (err == nil) != (w != "") || string(b) != w {
				t.Errorf("%s: %s on the real disk: %q, %v", c.name, f, b, err)
			}
			if w != "" {
				testkit.AssertNoLeak(t, r.readProj(f), c.name, translator)
			}
		}
	}
	if evs := r.bus.Recent(0); len(evs) > 0 {
		t.Errorf("the user is told: %+v", evs)
	}
}

// What is open. A binary file is searched for known values and nothing else, so
// a password that stands in no text shows in it; before addresses were covered,
// one in the same file kept it out by chance. And as a marker does, a cover
// stays where nobody can tell it: a piece of it in a text, or with too little
// beside it, and what a program packed. A catalogue that the sandbox compiles
// where none was has the stand-in of its source, which is longer than the
// address.
func TestCoveredGaps(t *testing.T) {
	head, source := translated()
	pw := testkit.Entropy(24, 9502)
	r := newRig(t, false, map[string]string{"a.po": source, "a.mo": catalogue(head, "cart", "DB_PASSWORD="+pw),
		"a.ttf": font("\x01\x02\x00", translator, unsigned)})
	r.p.quiet = 0
	b, _ := os.ReadFile(filepath.Join(r.proj, "a.mo"))
	shown := string(b)
	testkit.Check(t, testkit.Leak, !strings.Contains(shown, pw), "a password that only the catalogue has: %q", shown)
	cover := shown[strings.Index(shown, coverLead):][:len(translator)]
	_, po, _ := strings.Cut(r.readProj("a.po"), "Ada <")
	po, _, _ = strings.Cut(po, ">")
	ttf := r.readProj("a.ttf")
	at := strings.Index(ttf, coverLead)
	var packed strings.Builder
	w, _ := flate.NewWriter(&packed, flate.BestCompression)
	w.Write([]byte(shown))
	w.Close()
	for f, c := range map[string]string{
		"a.txt":   "Last-Translator: Ada <" + cover[:len(cover)-1] + "\n",
		"a.bin":   ttf[at-3 : at+coverOwn],
		"a.woff2": "wOF2" + packed.String(),
		"fr.mo":   catalogue(strings.Replace(head, translator, po, 1), "cart", "Panier"),
	} {
		r.sandboxWrite(f, c)
		b, _ := os.ReadFile(filepath.Join(r.real, f))
		got := string(b)
		if z, ok := strings.CutPrefix(got, "wOF2"); ok {
			b, _ := io.ReadAll(flate.NewReader(strings.NewReader(z)))
			got = string(b)
		}
		testkit.Check(t, testkit.Wrong, !strings.Contains(got, cover[:coverOwn]), "%s is masked on the real disk: %q", f, got)
	}
}

// What leaves a covered file as it is, or can't be taken, never writes the real
// one: it is the same file, with its time.
func TestCoveredIsLeftAlone(t *testing.T) {
	head, source := translated()
	mo, ttf := catalogue(head, "cart", "Warenkorb"), font("\x01\x02\x00", translator, unsigned)
	r := newRig(t, true, map[string]string{"de.po": source, "de.mo": mo, "a.ttf": ttf})
	r.p.quiet = 0
	stats := func() (out []os.FileInfo) {
		for _, f := range []string{"de.mo", "a.ttf"} {
			fi, err := os.Stat(filepath.Join(r.real, f))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, fi)
		}
		return out
	}
	mo, ttf = r.readProj("de.mo"), r.readProj("a.ttf")
	in := func(f string) string { return filepath.Join(r.proj, f) }
	before := stats()
	for _, c := range []struct {
		name string
		do   func() error
	}{
		{"nothing", func() error { return nil }},
		{"another time", func() error { return os.Chtimes(in("de.mo"), time.Now().Add(time.Hour), time.Now().Add(time.Hour)) }},
		{"the same bytes", func() error { return os.WriteFile(in("de.mo"), []byte(mo), 0o644) }},
		{"a copy over it", func() error {
			return errors.Join(os.WriteFile(in("tmp"), []byte(ttf), 0o644), os.Rename(in("tmp"), in("a.ttf")))
		}},
		{"away and back", func() error { return errors.Join(os.Rename(in("de.mo"), in("x")), os.Rename(in("x"), in("de.mo"))) }},
		{"not to be written", func() error { return os.Chmod(in("de.mo"), 0o444) }},
		{"to be written", func() error { return os.Chmod(in("de.mo"), 0o644) }},
		{"a copy beside it", func() error { return os.WriteFile(in("copy.mo"), []byte(mo), 0o644) }},
		{"cut", func() error { return os.WriteFile(in("de.mo"), []byte(mo[:strings.Index(mo, coverLead)+3]), 0o644) }},
		{"whole again", func() error { return os.WriteFile(in("de.mo"), []byte(mo), 0o644) }},
		{"an archive over it", func() error { return os.WriteFile(in("a.ttf"), []byte("PK\x03\x04"+ttf), 0o644) }},
		{"the font again", func() error { return os.WriteFile(in("a.ttf"), []byte(ttf), 0o644) }},
		{"the next launch", func() error { r.relaunch(nil); return nil }},
	} {
		if err := c.do(); err != nil {
			t.Fatal(c.name, err)
		}
		r.sync()
		r.sync()
		for i, fi := range stats() {
			if !os.SameFile(fi, before[i]) || !fi.ModTime().Equal(before[i].ModTime()) || fi.Mode() != before[i].Mode() {
				t.Errorf("%s: %s was written", c.name, fi.Name())
			}
		}
	}
}

// A catalogue or a font that doesn't keep to its format is read with care: no
// number in it leads out of the file, and no address shows.
func TestBrokenBinariesAreRead(t *testing.T) {
	head, source := translated()
	files := map[string]string{"a.po": source}
	add := func(ext, whole string, tables int) {
		for i := range tables {
			for _, b := range []string{"\x00", "\x01", "\x7f", "\xff"} {
				files[testkit.B64URL(string([]byte{byte(i), b[0]}))+ext] = whole[:i] + b + whole[i+1:]
			}
			files[testkit.B64URL(string([]byte{byte(i)}))+"cut"+ext] = whole[:i]
		}
	}
	add(".mo", catalogue(head, "cart", "Warenkorb"), 28+2*16)
	add(".ttf", font("\x01\x02", translator, unsigned), 12+3*16)
	add(".eot", wrapped(font("\x01\x02", translator, unsigned), 0), 82+12+3*16)
	add(".be", "\x95\x04\x12\xde"+catalogue(head, "cart", "Warenkorb")[4:], 28)
	r := newRig(t, false, files)
	shown := 0
	for f := range files {
		if b, err := os.ReadFile(filepath.Join(r.proj, f)); err == nil && !strings.HasSuffix(f, ".po") {
			testkit.AssertNoLeak(t, plain(string(b)), f, translator)
			shown++
		}
	}
	if shown == 0 || !slices.ContainsFunc(sortedKeys(r.p.Withheld), func(f string) bool { return strings.HasSuffix(f, ".mo") }) {
		t.Errorf("%d shown, %d withheld", shown, len(r.p.Withheld))
	}
}

// Two values can have covers that begin alike, and the shortest ones the same.
// Each gets its own value back, or the file stays where it is: never another's.
func TestCoversThatBeginAlike(t *testing.T) {
	const begins = len(coverLead) + coverOwn
	seen := map[string]string{}
	var one, two string
	for i := 0; two == ""; i++ {
		id := fmt.Sprintf("%032x", i)
		c := coverOf(id, begins)
		if one = seen[c]; one != "" {
			two = id
		}
		seen[c] = id
	}
	entry := func(id string, n int) store.Entry {
		return store.Entry{ID: id, Type: marker.Email, Value: strings.Repeat(id[len(id)-1:], n)}
	}
	for name, c := range map[string]struct {
		a, b store.Entry
		same bool
	}{
		"longer than what is alike": {entry(one, begins+6), entry(two, begins+6), false},
		"one is no longer":          {entry(one, begins), entry(two, begins+6), false},
		"the other is no longer":    {entry(one, begins+6), entry(two, begins), false},
		"neither":                   {entry(one, begins), entry(two, begins), true},
	} {
		r := newRig(t, false, nil)
		for range 2 { // each pass covers it anew
			if got := r.p.coverFor(c.a); got != coverOf(c.a.ID, len(c.a.Value)) && !c.same {
				t.Errorf("%s: the first is covered by %q", name, got)
			}
			if got := r.p.coverFor(c.b); (got == "") != c.same {
				t.Errorf("%s: the second is covered by %q", name, got)
			}
		}
		a, b := coverOf(c.a.ID, len(c.a.Value)), coverOf(c.b.ID, len(c.b.Value))
		found, whole := r.p.covers("x " + a + " " + b + " y")
		if c.same {
			if whole || len(found) > 0 {
				t.Errorf("%s: %v taken for %+v", name, whole, found)
			}
			continue
		}
		if !whole || len(found) != 2 || found[0].ent.ID != c.a.ID || found[1].ent.ID != c.b.ID {
			t.Errorf("%s: whole %v, %+v", name, whole, found)
		}
	}
}

// A catalogue has a line per translator, each with the same words beside the
// address: a check of every cover against every such place took the square of
// them. The sandbox can write any file, too.
func TestCoversAreLinear(t *testing.T) {
	head, po := translated()
	r := newRig(t, false, map[string]string{"a.po": po, "a.mo": catalogue(head, "cart", "Warenkorb")})
	e, shown := r.p.byReal["a.mo"], r.readProj("a.mo")
	cover := shown[strings.Index(shown, coverLead):][:len(translator)]
	work := map[string]func(size int) func(){
		"beside the same words": func(size int) func() {
			lines := []string{"Content-Type: text/plain; charset=UTF-8\n"}
			var addresses string
			for i := range size / 24 {
				a := fmt.Sprintf("ada.lovelace%d@corp-tools.io", i)
				lines = append(lines, fmt.Sprintf("k%06d", i), "Translator: Ada <"+a+">, 2024")
				addresses += a + "\n"
			}
			r := newRig(t, false, map[string]string{"a.txt": addresses, "a.mo": catalogue(lines[0], lines[1:]...)})
			b := []byte(r.readProj("a.mo"))
			return func() {
				if real, ok := r.p.uncover(r.p.byReal["a.mo"], b); !ok || string(real) != r.readReal("a.mo") {
					t.Fatal("not put back")
				}
			}
		},
	}
	for name, unit := range map[string]string{"one": cover + " ", "the word they begin with": coverLead, "one and the word": cover + coverLead, "half of one": cover[:20], "none": "x\n"} {
		work[name+", in a text"] = func(size int) func() {
			s := strings.Repeat(unit, size/len(unit))
			return func() { r.p.coverMarkers(s) }
		}
		work[name+", in a binary"] = func(size int) func() {
			b := []byte("\x00" + strings.Repeat(unit, size/len(unit)))
			return func() { r.p.uncover(e, b) }
		}
	}
	// Each key is all that follows it: none was ever written so.
	work["keys that lie in each other"] = func(size int) func() {
		n := size / 16
		b := make([]byte, 28+16*n+size)
		for i, v := range []int{0x950412de, 0, n, 28, 28 + 8*n} {
			binary.LittleEndian.PutUint32(b[4*i:], uint32(v))
		}
		for i := range 2 * n {
			at := 28 + 16*n + i%n
			binary.LittleEndian.PutUint32(b[28+8*i:], uint32(len(b)-at))
			binary.LittleEndian.PutUint32(b[32+8*i:], uint32(at))
		}
		copy(b[28+16*n:], strings.Repeat("a", size-len(translator))+translator)
		return func() {
			if out, _ := r.p.cover(b); out != nil {
				t.Fatal("taken for a catalogue")
			}
		}
	}
	for name, w := range work {
		if by := testkit.Growth(64<<10, testkit.MostGrowth, w); by >= testkit.MostGrowth {
			t.Errorf("%s: four times as much takes %.0f times as long", name, by)
		}
	}
}

// In paranoid mode a catalogue with an address in it stays out: what else it holds
// nobody knows (row 36 of the list of 2026-12-25).
func TestCoveredNotInParanoidMode(t *testing.T) {
	head, source := translated()
	mo := catalogue(head, "cart", "DB_PASSWORD="+testkit.Entropy(24, 9503))
	for _, mode := range []bool{false, true} {
		readers.Paranoid = mode
		t.Cleanup(func() { readers = detect.Config{} })
		r := newRig(t, false, map[string]string{"a.po": source, "a.mo": mo})
		if _, err := os.Stat(filepath.Join(r.proj, "a.mo")); (err != nil) != mode {
			t.Errorf("paranoid %v: a.mo in the projection: %v", mode, err)
		}
		if r.readReal("a.mo") != mo {
			t.Errorf("paranoid %v: the real a.mo changed", mode)
		}
	}
}
