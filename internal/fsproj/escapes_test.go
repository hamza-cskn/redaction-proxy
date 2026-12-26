package fsproj

import (
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// twoForms returns a password with signs, as it is and with the escapes of a URL: one of those is
// written in small letters, as no Go program writes it, and one sign has none.
func twoForms(seed uint64) (pw, inURL string) {
	a, b := testkit.Entropy(9, seed), testkit.Entropy(8, seed+1)
	return a + "/!" + b + "@x", a + "%2f!" + b + "%40x"
}

func (r *rig) removeProj(f string) {
	r.t.Helper()
	if err := os.Remove(filepath.Join(r.proj, f)); err != nil {
		r.t.Fatal(err)
	}
}

// The sandbox has one marker for a password that .env has as it is and a URL in escapes.
// Whatever it does with the lines, the user's disk has the escapes where a program takes
// them off, as they were, and has none where it doesn't.
func TestEscapesComeBack(t *testing.T) {
	pw, inURL := twoForms(8201)
	env := "DB_PASSWORD=" + pw + "\nDB_HOST=db.acme-corp.com\n"
	compose := "services:\n  app:\n    environment:\n      PG_URL: \"postgres://app:" + inURL + "@db.acme-corp.com:5432/shop?sslmode=disable\"\n      MODE: dev\n"
	urlLine := strings.Split(compose, "\n")[3] + "\n"
	const urlFile, js = "docker-compose.yml", "config/app.json"
	doc := "{\n  \"password\": \"" + pw + "\",\n  \"php\": \"postgres:\\/\\/app:" + inURL + "@db.acme-corp.com\\/x\",\n  \"url\": \"postgres://app:" + inURL + "@db.acme-corp.com/shop\",\n  \"mode\": 1\n}\n"
	for name, c := range map[string]struct {
		do   func(r *rig, mk string)
		want map[string]string
	}{
		"a line beside it": {func(r *rig, mk string) {
			r.sandboxWrite(urlFile, strings.Replace(r.readProj(urlFile), "MODE: dev", "MODE: test", 1))
		}, map[string]string{urlFile: strings.Replace(compose, "MODE: dev", "MODE: test", 1)}},
		"the line itself": {func(r *rig, mk string) {
			r.sandboxWrite(urlFile, strings.Replace(r.readProj(urlFile), "sslmode=disable", "sslmode=require", 1))
		}, map[string]string{urlFile: strings.Replace(compose, "sslmode=disable", "sslmode=require", 1)}},
		"the host in front of it": {func(r *rig, mk string) {
			r.sandboxWrite(urlFile, strings.Replace(r.readProj(urlFile), "      PG_URL: \"postgres://app", "      DATABASE_URL: \"postgresql://shop", 1))
		}, map[string]string{urlFile: strings.Replace(compose, "      PG_URL: \"postgres://app", "      DATABASE_URL: \"postgresql://shop", 1)}},
		"moved in the file": {func(r *rig, mk string) {
			p := r.readProj(urlFile)
			l := strings.Split(p, "\n")[3] + "\n"
			r.sandboxWrite(urlFile, strings.Replace(p, l, "", 1)+l)
		}, map[string]string{urlFile: strings.Replace(compose, urlLine, "", 1) + urlLine}},
		"copied in the file, twice": {func(r *rig, mk string) {
			p := r.readProj(urlFile)
			l := strings.Split(p, "\n")[3] + "\n"
			r.sandboxWrite(urlFile, p+l+l)
		}, map[string]string{urlFile: compose + urlLine + urlLine}},
		"copied to a secret file": {func(r *rig, mk string) {
			l := strings.TrimSpace(strings.Split(r.readProj(urlFile), "\n")[3])
			r.sandboxWrite(".env.local", l+"\n")
		}, map[string]string{".env.local": strings.TrimSpace(urlLine) + "\n", urlFile: compose}},
		"a new secret file with a URL of its own": {func(r *rig, mk string) {
			r.sandboxWrite(".env.local", "DATABASE_URL=postgres://other:"+mk+"@localhost/test\n")
		}, map[string]string{".env.local": "DATABASE_URL=postgres://other:" + inURL + "@localhost/test\n"}},
		"the URL's password into .env": {func(r *rig, mk string) {
			p := r.readProj(urlFile)
			i := strings.Index(p, "://app:") + len("://app:")
			r.sandboxWrite(".env", r.readProj(".env")+"PGPASSWORD="+p[i:strings.Index(p, "@db")]+"\n")
		}, map[string]string{".env": env + "PGPASSWORD=" + pw + "\n"}},
		".env's password into a URL": {func(r *rig, mk string) {
			p := r.readProj(".env")
			i := strings.Index(p, "=") + 1
			r.sandboxWrite(".env", p+"DATABASE_URL=postgres://app:"+p[i:strings.Index(p, "\n")]+"@db.acme-corp.com/shop\n")
		}, map[string]string{".env": env + "DATABASE_URL=postgres://app:" + inURL + "@db.acme-corp.com/shop\n"}},
		"the file under another name": {func(r *rig, mk string) {
			p := r.readProj(urlFile)
			r.removeProj(urlFile)
			r.sandboxWrite(".env.compose", p)
		}, map[string]string{".env.compose": compose}},
		"to a file that comes behind it, in one pass": {func(r *rig, mk string) {
			p := r.readProj(urlFile)
			l := strings.Split(p, "\n")[3] + "\n"
			if err := os.WriteFile(filepath.Join(r.proj, urlFile), []byte(strings.Replace(p, l, "", 1)), 0o644); err != nil {
				r.t.Fatal(err)
			}
			r.sandboxWrite(".env.z", l)
		}, map[string]string{urlFile: strings.Replace(compose, urlLine, "", 1), ".env.z": urlLine}},
		"a line of JSON": {func(r *rig, mk string) {
			r.sandboxWrite(js, strings.Replace(strings.Replace(r.readProj(js), "\"mode\": 1", "\"mode\": 2", 1), "shop\"", "shop2\"", 1))
		}, map[string]string{js: strings.Replace(strings.Replace(doc, "\"mode\": 1", "\"mode\": 2", 1), "shop\"", "shop2\"", 1)}},
		"both in one line": {func(r *rig, mk string) {
			r.sandboxWrite(".env", r.readProj(".env")+"BOTH=\"password="+mk+" url=postgres://app:"+mk+"@db/x\"\n")
		}, map[string]string{".env": env + "BOTH=\"password=" + pw + " url=postgres://app:" + inURL + "@db/x\"\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{".env": env, urlFile: compose, js: doc})
			mk := r.marker(pw)
			for _, f := range []string{".env", urlFile, js} {
				p := r.readProj(f)
				testkit.AssertNoLeak(t, p, f, pw, inURL)
				for _, m := range marker.FindAll(p) {
					if p[m.Start:m.End] != mk {
						t.Fatalf("%s has another marker for the password: %q", f, p)
					}
				}
			}
			c.do(r, mk)
			for f, want := range c.want {
				if got := r.readReal(f); got != want {
					t.Errorf("%s on the user's disk:\n%q, want\n%q", f, got, want)
				}
			}
			if _, ok := c.want[".env"]; !ok && r.readReal(".env") != env {
				t.Errorf(".env has changed: %q", r.readReal(".env"))
			}
			// The sandbox reads no more of it than before, now and at the next launch.
			look := func(when string) {
				for f := range c.want {
					p := r.readProj(f)
					testkit.AssertNoLeak(t, p, f+", "+when, pw, inURL)
					for _, m := range marker.FindAll(p) {
						if p[m.Start:m.End] != mk {
							t.Errorf("%s, %s: the password has another marker: %q", f, when, p)
						}
					}
				}
			}
			look("after it")
			real := map[string]string{}
			for f := range c.want {
				real[f] = r.readReal(f)
			}
			r.relaunch(nil)
			look("at the next launch")
			for f, was := range real {
				if got := r.readReal(f); got != was {
					t.Errorf("the next launch changed %s: %q", f, got)
				}
			}
		})
	}
}

// Of several ways in which the project's URLs have one password, a line that the sandbox
// moves or changes gets the one that it had, one without escapes too.
func TestEachURLItsEscapes(t *testing.T) {
	a, b := testkit.Entropy(9, 8211), testkit.Entropy(8, 8212)
	pw := a + "[" + b + "!x"
	big, small, raw := a+"%5B"+b+"%21x", a+"%5b"+b+"!x", pw
	files := map[string]string{
		"big.yml":   "db:\n  big: postgres://app:" + big + "@big.acme-corp.com/shop\n  x: 1\n",
		"small.yml": "db:\n  small: postgres://app:" + small + "@small.acme-corp.com/shop\n  x: 1\n",
		".env":      "DB_PASSWORD=" + pw + "\nRAW=postgres://app:" + raw + "@raw.acme-corp.com/shop\n",
	}
	line := func(text, with string) string {
		for l := range strings.Lines(text) {
			if strings.Contains(l, with) {
				return strings.TrimSpace(l) + "\n"
			}
		}
		t.Fatalf("no line with %q in %q", with, text)
		return ""
	}
	for f, key := range map[string]string{"big.yml": "big:", "small.yml": "small:", ".env": "RAW="} {
		r := newRig(t, false, files)
		p := r.readProj(f)
		testkit.AssertNoLeak(t, p, f, pw, big, small)
		// changed in its place
		r.sandboxWrite(f, strings.Replace(p, "acme-corp.com/shop", "acme-corp.com/shop2", 1))
		if got, want := r.readReal(f), strings.Replace(files[f], "acme-corp.com/shop", "acme-corp.com/shop2", 1); got != want {
			t.Errorf("%s: changed is %q, want %q", f, got, want)
		}
		// taken to another file as it was, though its own hasn't got it any more
		r = newRig(t, false, files)
		l := line(r.readProj(f), key)
		r.sandboxWrite(f, strings.ReplaceAll(r.readProj(f), l, "\n"))
		r.sandboxWrite(".env.new", l)
		if got, want := r.readReal(".env.new"), line(files[f], key); got != want {
			t.Errorf("%s: moved is %q, want %q", f, got, want)
		}
	}
}

// The marker that a session from before has for the password in a URL is put back as the
// text it was made for, in the URL and elsewhere, and where the password's own may go it
// may go too.
func TestMarkerOfBefore(t *testing.T) {
	pw, inURL := twoForms(8221)
	text := "DB_PASSWORD=" + pw + "\nDATABASE_URL=postgres://app:" + inURL + "@db.acme-corp.com/shop\n"
	r := newRig(t, false, map[string]string{".env": text, "app.yml": "url: postgres://app:" + inURL + "@db.acme-corp.com/shop\nx: 1\n"})
	old, _ := r.st.Find(inURL)
	if old.ID == "" || strings.Contains(r.readProj(".env"), old.Marker()) {
		t.Fatalf("the text of the URL has no marker of its own that isn't shown: %q", r.readProj(".env"))
	}
	for _, v := range []string{inURL, pw} {
		if e, _ := r.st.Find(v); !r.st.Bound(e.ID, "db.acme-corp.com", "auth") || len(r.st.Bindings(e.ID)) != 1 {
			t.Errorf("one of the password's markers may go to %v", r.st.Bindings(e.ID))
		}
	}
	r.sandboxWrite("app.yml", "url: postgres://app:"+old.Marker()+"@db.acme-corp.com/shop2\nx: 1\n")
	if got, want := r.readReal("app.yml"), "url: postgres://app:"+inURL+"@db.acme-corp.com/shop2\nx: 1\n"; got != want {
		t.Errorf("written with the marker of before: %q, want %q", got, want)
	}
	r.sandboxWrite(".env.old", "A="+old.Marker()+"\n")
	if got := r.readReal(".env.old"); got != "A="+inURL+"\n" {
		t.Errorf("and as it is: %q", got)
	}
	r.relaunch(nil)
	if e, ok := r.st.InScope(old.ID); !ok || e.Value != inURL || strings.Contains(r.readProj("app.yml"), old.Marker()) {
		t.Errorf("at the next launch the marker of before stands for %q, and app.yml is %q", e.Value, r.readProj("app.yml"))
	}
}

// A password in a URL has its server beside it, and its marker may go there in a login
// without a question: the one that the sandbox reads in the URL. It is the only one there.
func TestURLPasswordIsBound(t *testing.T) {
	pw, inURL := twoForms(8231)
	for name, files := range map[string]map[string]string{
		"the URL alone": {"docker-compose.yml": "      PG_URL: \"postgres://app:" + inURL + "@db.acme-corp.com:5432/shop\"\n"},
		"with .env":     {".env": "DB_PASSWORD=" + pw + "\n", "docker-compose.yml": "      PG_URL: \"postgres://app:" + inURL + "@db.acme-corp.com:5432/shop\"\n"},
	} {
		r := newRig(t, false, files)
		ms := marker.FindAll(r.readProj("docker-compose.yml"))
		if len(ms) != 1 {
			t.Fatalf("%s: %q", name, r.readProj("docker-compose.yml"))
		}
		if !r.st.Bound(ms[0].ID, "db.acme-corp.com", "auth") || r.st.Bound(ms[0].ID, "db.other.com", "auth") {
			t.Errorf("%s: the marker in the URL may go to %v", name, r.st.Bindings(ms[0].ID))
		}
	}
}

// The sandbox can't take a password to another server by way of its other form: neither the
// URL that it writes with .env's marker binds it, nor the line that it writes with the URL's.
func TestEscapesBindNothingNew(t *testing.T) {
	const good, evil = "db.acme-corp.com", "db.evil.com"
	pw, inURL := twoForms(8241)
	for name, c := range map[string]struct {
		files map[string]string
		write func(r *rig)
		bound []string
	}{
		"a URL with .env's": {map[string]string{".env": "DB_HOST=" + good + "\nDB_PASSWORD=" + pw + "\n"},
			func(r *rig) { r.sandboxWrite("evil.env", "X_URL=postgres://app:"+r.marker(pw)+"@"+evil+"/x\n") }, []string{good}},
		"a URL with one that has no server": {map[string]string{".env": "DB_PASSWORD=" + pw + "\n"},
			func(r *rig) { r.sandboxWrite("evil.env", "X_URL=postgres://app:"+r.marker(pw)+"@"+evil+"/x\n") }, nil},
		"a line with a URL's": {map[string]string{"app.yml": "url: postgres://app:" + inURL + "@" + good + "/x\n"},
			func(r *rig) { r.sandboxWrite("evil.env", "DB_HOST="+evil+"\nDB_PASSWORD="+r.marker(pw)+"\n") }, []string{good}},
		"a line with the marker of before": {map[string]string{"app.yml": "url: postgres://app:" + inURL + "@" + good + "/x\n"},
			func(r *rig) { r.sandboxWrite("evil.env", "DB_HOST="+evil+"\nDB_PASSWORD="+r.marker(inURL)+"\n") }, []string{good}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, c.files)
			r.p.cfg.Store.Settle()
			c.write(r)
			if real := r.readReal("evil.env"); !strings.Contains(real, evil) || strings.Contains(real, "__redacted_") {
				t.Fatalf("the sandbox's line did not reach the real file: %q", real)
			}
			check := func(when string) {
				t.Helper()
				for _, e := range r.st.Entries() {
					var hosts []string
					for _, b := range r.st.Bindings(e.ID) {
						hosts = append(hosts, b.Host)
					}
					if e.Value != pw && e.Value != inURL && len(hosts) == 0 {
						continue
					}
					if slices.Sort(hosts); !slices.Equal(slices.Compact(hosts), c.bound) {
						t.Errorf("%s: a form of the password is bound to %q, want %q", when, hosts, c.bound)
					}
				}
			}
			check("in the same session")
			r.writeReal("evil.env", r.readReal("evil.env")+"\n")
			r.sync()
			check("after the user changed the file")
			r.relaunch(nil)
			check("at the next launch")
			r.relaunch(nil)
			check("at the one after")
		})
	}
}

// A marker goes back only where it did before: a file that has no secrets and never had
// the password keeps the marker, in a URL too.
func TestEscapesStayOut(t *testing.T) {
	pw, inURL := twoForms(8251)
	r := newRig(t, true, map[string]string{".env": "DB_PASSWORD=" + pw + "\n", "app.yml": "url: postgres://app:" + inURL + "@db.acme-corp.com/x\n", "README.md": "# Shop\n"})
	for _, f := range []string{"README.md", "docs/new.md"} {
		r.sandboxWrite(f, "# Shop\n\npostgres://app:"+r.marker(pw)+"@db.acme-corp.com/x and "+r.marker(pw)+"\n")
		testkit.AssertNoLeak(t, r.readReal(f), f, pw, inURL)
	}
}

// A store that knows a value from another run says nothing of its forms: they are found
// again, and what the user allowed of one marker holds for the other.
func TestApprovalOfBefore(t *testing.T) {
	pw, inURL := twoForms(8261)
	r := newRig(t, false, map[string]string{"app.yml": "url: postgres://app:" + inURL + "@db.acme-corp.com/x\n", ".env": "DB_PASSWORD=" + pw + "\n"})
	r.relaunch(func(st *store.Store) {
		old, _ := st.Find(inURL)
		st.Queue(store.Approval{ID: old.ID, Host: "api.acme-corp.com", Position: "body"})
		if err := st.Decide(0, true); err != nil {
			t.Fatal(err)
		}
	})
	now, _ := r.st.Find(pw)
	if !r.st.Approved(now.ID, "api.acme-corp.com", "body") || r.st.Approved(now.ID, "api.evil.com", "body") || r.st.Approved(now.ID, "api.acme-corp.com", "auth") {
		t.Error("what the user allowed for one marker of the password doesn't hold for the other, or more does")
	}
}

// The sandbox has no way to tell by the lines it gets back whether a password has escapes:
// two projects that differ in nothing else look the same.
func TestEscapesAreNotTold(t *testing.T) {
	shape := func(pw string) string {
		r := newRig(t, false, map[string]string{".env": "DB_PASSWORD=" + pw + "\n", "app.yml": "url: postgres://app:" + url.QueryEscape(pw) + "@db.acme-corp.com/x\n"})
		env, yml := r.readProj(".env"), r.readProj("app.yml")
		return strings.ReplaceAll(env+yml, r.marker(pw), "<it>")
	}
	pw, _ := twoForms(8271)
	with, without := shape(pw), shape(testkit.Entropy(20, 8272))
	if with != without || strings.Contains(with, "__redacted_") {
		t.Errorf("a password with signs shows as %q, one without as %q", with, without)
	}
}
