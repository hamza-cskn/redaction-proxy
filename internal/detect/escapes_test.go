package detect

import (
	"net/url"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A password that a project has as it is and in a URL's escapes has one marker, whatever
// comes first, whoever made the escapes, and however often the URL is escaped itself. In the
// sandbox a database that was opened with one is asked with the other, and a program that
// builds the URL gets the one that the file has: no escape changes a marker.
func TestOnePasswordOneMarker(t *testing.T) {
	a, b := testkit.Entropy(9, 8101), testkit.Entropy(8, 8102)
	pw := a + "/!" + b + "@x"
	esc := url.QueryEscape(pw)
	js := strings.ReplaceAll(esc, "%21", "!") // encodeURIComponent leaves it
	lower := strings.NewReplacer("%2F", "%2f").Replace(esc)
	for name, c := range map[string]struct{ file, text string }{
		// evrone/go-clean-template
		"compose":           {"docker-compose.yml", "      POSTGRES_PASSWORD: \"" + pw + "\"\n      PG_URL: \"postgres://user:" + esc + "@db:5432/db\"\n"},
		"the URL first":     {".env", "DATABASE_URL=postgres://app:" + esc + "@db.acme-corp.com:5432/shop\nDB_PASSWORD=" + pw + "\n"},
		"three writers":     {".env", "DB_PASSWORD=" + pw + "\nA_URL=postgres://app:" + esc + "@db/a\nB_URL=postgres://app:" + js + "@db/b\nC_URL=postgres://app:" + lower + "@db/c\n"},
		"the same URL":      {"a.yml", "url: postgres://app:" + esc + "@db/a\n---\nurl: postgres://app:" + esc + "@db/a\npassword: " + pw + "\n"},
		"JSON":              {"config.json", `{"password": "` + pw + `", "url": "postgres://app:` + esc + `@db/app", "php": "postgres:\/\/app:` + esc + `@db\/app"}` + "\n"},
		"in another's":      {"a.txt", "password: " + pw + "\nhttps://acme-corp.com/login?next=" + url.QueryEscape("https://app:"+esc+"@gems.acme-corp.com/") + "&x=1\n"},
		"no user":           {".env", "REDIS_PASSWORD=" + pw + "\nREDIS_URL=redis://:" + esc + "@cache.acme-corp.com:6379/0\n"},
		"several hosts":     {".env", "MONGO_PASSWORD=" + pw + "\nMONGO_URL=mongodb://app:" + esc + "@a.acme-corp.com:27017,b.acme-corp.com:27017/app\n"},
		"as it is in a URL": {".env", "DB_PASSWORD=" + a + "[" + b + "\nDATABASE_URL=postgres://app:" + a + "[" + b + "@db.acme-corp.com/shop\n"},
		"no host":           {".env", "DB_PASSWORD=" + pw + "\nDATABASE_URL=postgresql://app:" + esc + "@/shop?host=/cloudsql/acme:europe-west1:db\n"},
		"a scheme's name":   {"test_db_url.py", "url = f\"{scheme}://app:" + esc + "@db.acme-corp.com:5433/test\"\npassword = \"" + pw + "\"\n"},
	} {
		p := ProfileDefault
		if c.file == ".env" {
			p = ProfileSecretHeavy
		}
		e, st := newEngine(t, Config{})
		res, err := e.RedactFile(c.file, c.text, p, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		testkit.AssertNoLeak(t, res.Text, name, pw, esc, js, lower)
		ms := marker.FindAll(res.Text)
		if len(ms) < 2 {
			t.Errorf("%s: is shown as %q", name, res.Text)
			continue
		}
		for _, m := range ms {
			if en, _ := st.Lookup(m.ID); m.ID != ms[0].ID || en.Value != en.AsRead() || strings.Contains(en.Value, "%") {
				t.Errorf("%s: a marker stands for %q, and not for what a program reads: %q", name, en.Value, res.Text)
			}
		}
		if res.Real() != c.text {
			t.Errorf("%s: the spans don't give the file back: %q", name, res.Real())
		}
		// The text that the URL has is known everywhere, as before.
		if log := "login with " + esc + " failed\n"; strings.Contains(c.text, esc) {
			got, err := e.Redact(log, ProfileDefault, store.Origin{Source: store.SourceSandbox})
			if err != nil || strings.Contains(got.Text, esc) {
				t.Errorf("%s: %q is shown as %q, %v", name, log, got.Text, err)
			}
		}
	}
}

// Two passwords that differ keep two markers, however alike they are: in one sign, in what
// is an escape in one and is none in the other, or because no program reads the escapes.
func TestTwoPasswordsTwoMarkers(t *testing.T) {
	a, b := testkit.Entropy(9, 8111), testkit.Entropy(8, 8112)
	for name, c := range map[string][2]string{
		"another sign":              {a + "/" + b, a + "%3F" + b},
		"escaped twice":             {a + "/" + b, a + "%252F" + b},
		"a plus is no blank":        {a + " /" + b, a + "+%2F" + b},
		"broken escapes":            {a + "/%zz" + b, a + "%2F%zz" + b},
		"what is no text":           {a + "\xff" + b, a + "%FF" + b},
		"a line's end":              {a + b, a + "%0A" + b},
		"an escape that is a value": {a + "%2F" + b, a + "%2F" + b},
	} {
		text := "      DB_PASSWORD: \"" + c[0] + "\"\n      DB_URL: \"postgres://app:" + c[1] + "@db.acme-corp.com/shop\"\n"
		e, _ := newEngine(t, Config{})
		res, err := e.RedactFile("docker-compose.yml", text, ProfileDefault, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		testkit.AssertNoLeak(t, res.Text, name, c[0], c[1])
		if ms := marker.FindAll(res.Text); len(ms) != 2 || ms[0].ID == ms[1].ID {
			t.Errorf("%s: %q is shown as %q", name, text, res.Text)
		}
		if res.Real() != text {
			t.Errorf("%s: the spans don't give the file back: %q", name, res.Real())
		}
	}
	// What is in no text, a sign of Latin-1, a program sends all the same.
	e, st := newEngine(t, Config{})
	res, err := e.RedactFile("a.yml", "url: postgres://app:"+a+"%E9"+b+"@db/shop\n", ProfileDefault, fromFile)
	if err != nil {
		t.Fatal(err)
	}
	if ms := marker.FindAll(res.Text); len(ms) != 1 {
		t.Errorf("%q", res.Text)
	} else if en, _ := st.Lookup(ms[0].ID); en.AsRead() != a+"\xe9"+b {
		t.Errorf("the password with %%E9 is read as %q", en.AsRead())
	}
}

// A variable that has the escapes itself is another string to a program than the password:
// it keeps a marker of its own, so that both can be written back. Where it may go is one.
func TestEscapesInAVariable(t *testing.T) {
	pw := testkit.Entropy(9, 8121) + "/" + testkit.Entropy(8, 8122)
	esc := url.QueryEscape(pw)
	e, st := newEngine(t, Config{})
	res, err := e.RedactFile("app.yml", "db:\n  password: "+pw+"\n  password_in_urls: "+esc+"\n  url: postgres://app:"+esc+"@db/app\n", ProfileDefault, fromFile)
	if err != nil {
		t.Fatal(err)
	}
	ms := marker.FindAll(res.Text)
	if len(ms) != 3 || ms[0].ID != ms[2].ID || ms[0].ID == ms[1].ID {
		t.Fatalf("shown is %q", res.Text)
	}
	st.Bind(ms[0].ID, store.Binding{Host: "db", Position: "auth"})
	if en, _ := st.Lookup(ms[1].ID); en.Value != esc || en.AsRead() != pw || !st.Bound(en.ID, "db", "auth") || st.Bound(en.ID, "other", "auth") {
		t.Errorf("the variable's marker stands for %q, read as %q", en.Value, en.AsRead())
	}
}

// InURL finds the password of a URL whatever stands in its place, a marker too, and
// nothing else: a password that a program takes as it is gets no escapes.
func TestInURL(t *testing.T) {
	for _, c := range []struct {
		text  string // PW is the place
		times int
	}{
		{"postgres://app:PW@db", 1},
		{"postgres://:PW@db:5432/x", 1},
		{"DATABASE_URL=\"mysql2://root:PW@127.0.0.1:33060/test?x=1\"", 1},
		{"jdbc:mysql://app:PW@db/x", 1},
		{"see https://acme-corp.com/a, https://bot:PW@git.acme-corp.com/shop.git and https://acme-corp.com", 1},
		{"mongodb://app:PW@a:27017,b:27017/x", 1},
		{`{"url": "postgres:\/\/app:PW@db\/x"}`, 1},
		{"postgresql://app:PW@/shop?host=/cloudsql/acme:europe-west1:db", 1}, // urlforms_test.go
		{`"https://app:PW@" + host`, 1},
		{`f"{scheme}://app:PW@db.acme-corp.com:5433/test"`, 1},
		{`url = driver + "://app:PW@db.acme-corp.com/x"`, 1},
		{"${PROFILE-postgres}://root:PW@${PROFILE:-postgres}/app", 1},
		{"postgres://app:PWx@db", 1},
		{"postgres://app:xPW@db", 1},
		{"?next=https%3A%2F%2Fapp%3APW%40db%2F&x=1", 2},
		{"/upstream/http%253A%252F%252Fclient%253APW%2540gems.acme-corp.com/names", 3},
		{"DB_PASSWORD=PW", 0},
		{"password: PW", 0},
		{"PW", 0},
		{"app:PW@tcp(db:3306)/shop", 0}, // Go's MySQL driver takes no escapes off
		{"postgres://app:x@db/PW", 0},
		{"postgres://PW:x@db/", 0},
		{"postgres://PW@db/", 0},
		{"https://acme-corp.com/a:PW@b", 0},
		{"postgres://db/x?note=a:PW@b", 0},
		{"https://acme-corp.com:PW/a", 0},
		{"postgres://app:x@db\npassword:PW@x", 0},
		{"postgres://app: is the user, password:PW", 0},
	} {
		for _, pw := range []string{"PW", "x", "__redacted_password_" + strings.Repeat("0a", 16) + "__", "Zq7%2FkP2m", "Zq/@7", "1"} {
			at := strings.Index(c.text, "PW")
			text := c.text[:at] + pw + c.text[at+2:]
			if got := InURL(text, at, at+len(pw)); got != c.times {
				t.Errorf("%q: %d, want %d", text, got, c.times)
			}
		}
	}
}

// What Spellings gives is read as the password, by the parsers that say so and as often as
// it is told, and it is what the project's own URLs have, if they do.
func TestSpellings(t *testing.T) {
	_, st := newEngine(t, Config{})
	reg := func(v string) store.Entry {
		mk, err := st.Register(v, marker.Password, store.Origin{Source: store.SourceFile, Rule: "url-password"})
		if err != nil {
			t.Fatal(err)
		}
		en, _ := st.Lookup(marker.FindAll(mk)[0].ID)
		return en
	}
	entry := func(v string, inURLs ...string) store.Entry {
		en := reg(v)
		for _, x := range inURLs {
			st.ReadAs(reg(x).ID, en.ID)
		}
		en, _ = st.Lookup(en.ID)
		return en
	}
	for name, c := range map[string]struct {
		en    store.Entry
		times int
		want  []string
	}{
		"letters":               {entry("Zq7kP2m"), 1, []string{"Zq7kP2m"}},
		"never in a URL":        {entry("Zq/7 k+P@2%m"), 1, []string{"Zq%2F7%20k%2BP%402%25m"}},
		"in a URL in a URL":     {entry("Zq/8k"), 2, []string{"Zq%252F8k"}},
		"as the project has it": {entry("Zq/9k!", "Zq%2f9k!"), 1, []string{"Zq%2f9k!"}},
		"two in the project":    {entry("Zq/1k!", "Zq%2f1k!", "Zq%2F1k%21"), 1, []string{"Zq%2F1k%21", "Zq%2f1k!"}},
		"as it is":              {entry("Zq!2k[", "Zq!2k["), 1, []string{"Zq!2k[", "Zq%212k%5B"}},
		"as it is, and not":     {entry("Zq[3k", "Zq[3k", "Zq%5B3k"), 1, []string{"Zq%5B3k", "Zq[3k"}},
		"where some misread it": {entry("Zq@6k", "Zq@6k"), 1, []string{"Zq%406k"}},
		"where it breaks it":    {entry("Zq/4k", "Zq/4k"), 1, []string{"Zq%2F4k"}},
		"the inner one's":       {entry("Zq/5k", "Zq%2F5k"), 2, []string{"Zq%252F5k"}},
	} {
		got := Spellings(st, c.en, c.times)
		if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		for _, v := range got {
			for range c.times {
				u, err := url.PathUnescape(v)
				if err != nil {
					t.Fatalf("%s: %q: %v", name, v, err)
				}
				v = u
			}
			if v != c.en.Value {
				t.Errorf("%s: %q is read as %q", name, c.en.Value, v)
			}
		}
	}
	mk, err := st.Register("2a01:4f8:1039::5", marker.IP, store.Origin{Source: store.SourceFile})
	if err != nil {
		t.Fatal(err)
	}
	address, _ := st.Lookup(marker.FindAll(mk)[0].ID)
	if got := Spellings(st, address, 1); len(got) != 1 || got[0] != address.Value || NeedsEscapes(address) {
		t.Errorf("an address, which is no password: %q", got)
	}
	// The marker of the text itself, which a session from before has, is that text.
	text := reg("Zq%2f9k!")
	if got := Spellings(st, text, 1); len(got) == 0 || got[0] != "Zq%2f9k!" {
		t.Errorf("%q", got)
	}
}
