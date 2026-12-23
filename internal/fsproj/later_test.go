package fsproj

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A value is hidden wherever it occurs from the moment it is known. In these
// tests a file that holds it was projected before that.

// learn makes v known, as a file or a response with it does.
func (r *rig) learn(v string) {
	r.t.Helper()
	if _, err := r.st.Register(v, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"}); err != nil {
		r.t.Fatal(err)
	}
}

// age gives the projected file f an old stat. Within racyWindow a stat
// vouches for nothing, and the file is compared by its content.
func (r *rig) age(f string) {
	r.t.Helper()
	at := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(r.proj, f), at, at); err != nil {
		r.t.Fatal(err)
	}
	r.sync() // takes the stat
}

// holding lists the files of the projection with v in clear in their name,
// their content or, for a link, its target.
func (r *rig) holding(v string) []string {
	r.t.Helper()
	var out []string
	err := filepath.WalkDir(r.proj, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		has, _ := os.Readlink(p)
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			has = strings.ReplaceAll(string(b), "\x00", "") // in UTF-16 too
		}
		if name, _ := filepath.Rel(r.proj, p); strings.Contains(name+"\n"+has, v) {
			out = append(out, name)
		}
		return nil
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return out
}

// phpJWT is lines 127, 287, 288, 306, 322 and 338 of the README of
// firebase/php-jwt, and one of its tests/Unit/JWTTest.php. The key begun in
// line 306 never ends. The code behind it once counted as the key: a piece of
// that is in the test, and a piece of what was hidden there is in line 287.
func phpJWT(t *testing.T) map[string]string {
	_, keyPEM, _ := tlsPair(t)
	return map[string]string{
		"README.md": "$privateKey = <<<EOD\n" + keyPEM + "EOD;\n\n" +
			"$decoded1 = JWT::decode($jwt1, $keys);\n$decoded2 = JWT::decode($jwt2, $keys);\n\n" +
			"$privateRsKey = '" + testkit.PEM("BEGIN RSA PRIVATE KEY") + " ...';\n" +
			"$decoded = JWT::decode($jwt, new Key($publicKey, 'PS256'));\n" +
			"$decoded = JWT::decode($jwt, JWK::parseKeySet($jwks));\n",
		"tests/Unit/JWTTest.php": "        $decoded = JWT::decode($jwt, new Key($publicKey, 'RS256'));\n",
	}
}

// A file is redacted with what is known later, however new it is. For the
// key of line 127 the README is on disk with a stand-in, which once passed
// for a change of the sandbox's.
func TestLaterKnownValueBesideAKey(t *testing.T) {
	pw := testkit.Entropy(20, 71)
	seen := map[bool]string{}
	for _, old := range []bool{true, false} {
		files := phpJWT(t)
		files["README.md"] = "// the account of the demo: " + pw + "\n" + files["README.md"]
		r := newRig(t, false, files)
		if old {
			r.age("README.md")
		}
		r.learn(pw)
		r.sync()
		if got := r.holding(pw); len(got) > 0 {
			t.Errorf("old %v: the known password is in clear in %v", old, got)
		}
		seen[old] = testkit.LegacyView(string(r.p.unstandin(r.p.byReal["README.md"], []byte(r.readProj("README.md")))))
	}
	if seen[false] != seen[true] {
		t.Errorf("a new file is not redacted as an old one is:\n%s\nwant\n%s", seen[false], seen[true])
	}
}

// Only the text of a file is redacted again. Anywhere else a value that was
// not known yet stays in clear until the next launch, which knows it when it
// projects the file: then a binary file with it is withheld, and a name or a
// link's target has its marker.
func TestLaterKnownValueByPlace(t *testing.T) {
	pw := testkit.Entropy(20, 71)
	for _, c := range []struct {
		name          string
		gap           testkit.Gap
		file, content string
		link          string // its target, for a link
	}{
		{name: "text", file: "notes.txt", content: "the account of the shop: " + pw + "\n"},
		{name: "text with a NUL", file: "notes.txt", content: "the \x00 account of the shop: " + pw + "\n"},
		{name: "text in UTF-16", file: "notes.txt", content: in(t, encUTF16LE, "\ufeffthe account of the shop: "+pw+"\n")},
		{name: "binary file", gap: testkit.Leak, file: "shop.dump", content: "\x00\x01\xffthe account of the shop: " + pw + "\n"},
		{name: "file name", gap: testkit.Leak, file: "backup-" + pw + ".txt", content: "of the shop\n"},
		{name: "link target", gap: testkit.Leak, file: "latest", link: "backup-" + pw + ".txt"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, false, nil)
			if c.link != "" {
				if err := os.Symlink(c.link, filepath.Join(r.real, c.file)); err != nil {
					t.Fatal(err)
				}
			} else {
				r.writeReal(c.file, c.content)
			}
			r.sync()
			if len(r.holding(pw)) == 0 {
				t.Fatal("the value is known before anything taught it")
			}
			r.learn(pw)
			r.sync()
			got := r.holding(pw)
			testkit.Check(t, c.gap, len(got) == 0, "in clear although it is known: %q", got)
			r.relaunch(nil)
			if got := r.holding(pw); len(got) > 0 {
				t.Errorf("in clear after the next launch: %q", got)
			}
		})
	}
}

// The sandbox changes a file in the very pass that finds the dictionary
// grown, between the file's turn and the re-scrub. The re-scrub leaves it to
// the next pass, which takes the change over, and is made up for then.
func TestLaterKnownValueInAFileJustChanged(t *testing.T) {
	pw := testkit.Entropy(20, 71)
	r := newRig(t, true, map[string]string{"a.txt": "one\nthe account of the shop: " + pw + "\nthree\n"})
	git := r.p.cfg.Git
	r.p.cfg.Git = func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "check-ignore" { // the turn of new.txt, after that of a.txt
			b := strings.Replace(r.readProj("a.txt"), "three", "3", 1)
			if err := os.WriteFile(filepath.Join(r.proj, "a.txt"), []byte(b), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return git(ctx, args...)
	}
	r.learn(pw)
	r.sandboxWrite("new.txt", "hello\n")
	for range 3 {
		r.sync()
	}
	if got := r.holding(pw); len(got) > 0 {
		t.Errorf("in clear although it is known: %v", got)
	}
	if got, want := r.readReal("a.txt"), "one\nthe account of the shop: "+pw+"\n3\n"; got != want {
		t.Errorf("the sandbox's change did not reach the real file: %q, want %q", got, want)
	}
}

// A file with a cut (cut.go) is projected again too when a value in it becomes
// known later: at the start by a file after it, at run time in the pass in
// which the sandbox changes it. The text behind the cut and the value come
// back all the same.
func TestCutFileProjectedAgain(t *testing.T) {
	key, pw := bigKey(9000, 98), testkit.Entropy(20, 72)
	real := "one\nKEY = \"" + key + "\"\nthe account of the shop: " + pw + "\nthree\n"
	want := swap(t, real, "three", "3")
	check := func(t *testing.T, r *rig) {
		t.Helper()
		seen := r.readProj("a.txt")
		testkit.AssertNoLeak(t, seen, "the projection", key[40:120], pw)
		if !detect.CutPattern.MatchString(seen) {
			t.Errorf("no cut in the projection: %.200q", seen)
		}
	}
	t.Run("at the start", func(t *testing.T) {
		r := newRig(t, false, map[string]string{"a.txt": real, "b.yml": "password: " + pw + "\n"})
		check(t, r)
		r.sandboxWrite("a.txt", swap(t, r.readProj("a.txt"), "three", "3"))
		if got := r.readReal("a.txt"); got != want {
			t.Errorf("the real file has %d bytes, want %d", len(got), len(want))
		}
	})
	t.Run("while the sandbox changes it", func(t *testing.T) {
		r := newRig(t, true, map[string]string{"a.txt": real})
		git, changed := r.p.cfg.Git, false
		r.p.cfg.Git = func(ctx context.Context, args ...string) ([]byte, error) {
			if args[0] == "check-ignore" && !changed { // the turn of new.txt, after that of a.txt
				changed = true
				if err := os.WriteFile(filepath.Join(r.proj, "a.txt"), []byte(swap(t, r.readProj("a.txt"), "three", "3")), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			return git(ctx, args...)
		}
		r.learn(pw)
		r.sandboxWrite("new.txt", "hello\n")
		for range 3 {
			r.sync()
		}
		if check(t, r); !changed || r.readReal("a.txt") != want {
			t.Errorf("changed: %v; the real file has %d bytes, want %d", changed, len(r.readReal("a.txt")), len(want))
		}
	})
}

// An edit of a line writes back all of it as it was but for the edit, every
// digit of it, whatever a known address stands beside. In
// jhipster_family_member_1.svg of jhipster/jhipster-sample-app an address stood
// inside longer dotted numbers. Its stand-in went there and was not found there
// again (standin.FindAll), so the stand-in's numbers went to the real file; or
// half of them, when the first made a known address of the numbers before it.
func TestEditBesideAKnownAddress(t *testing.T) {
	const v4, v6, net6 = "23.94.71.18", "2a01:4f8:9::5", "2a01:4f8:7::/48"
	hosts := "the shop is at " + v4 + ", at " + v6 + " and at 3.1.7.1, others at " + net6 + "\n"
	for _, c := range []struct {
		name, line string
		drawn      bool // in a drawing, where it is no address
	}{
		{"the path of an icon", `<path d="m2 .5 3.1.7.` + v4 + ` 1 .2 1"/>`, true},
		{"the path of an icon, numbers behind it", `<path d="m` + v4 + `.3 1 .2 1"/>`, true},
		{"the points of an icon", `<polyline points="` + v4 + ` 1 .2"/>`, true},
		{"tcpdump, with its port", "<b>IP " + v4 + ".443 > 192.0.2.7.51234: Flags [S.]</b>", false},
		{"netstat of macOS and the BSDs", "<b>tcp4       0      0  " + v4 + ".22         " + v4 + ".51234        ESTABLISHED</b>", false},
		{"the index of a row in an SNMP MIB", "<b>iso.3.6.1.2.1.4.20.1.1." + v4 + " = IpAddress: " + v4 + "</b>", false},
		{"the numbers before it are an address too", "<b>3.1.7." + v4 + "</b>", false},
		{"digits on both sides", "<b>9" + v4 + "90</b>", false},
		{"a digit before an IPv6 address", "<b>9" + v6 + "</b>", false},
		{"IPv6 in tcpdump", "<b>IP6 " + v6 + ".443 > " + v6 + ".51234: Flags [.]</b>", false},
		{"a port", "<b>http://" + v4 + ":8080/</b>", false},
		{"a prefix length", "<b>" + v4 + "/32</b>", false},
		{"a netmask", "<b>" + v4 + "/255.255.255.0</b>", false},
		{"another address", "<b>" + v4 + "/" + v4 + ":9092</b>", false},
		{"the end of a sentence", "<b>It is " + v4 + ". 5 of 7 know it.</b>", false},
		{"letters and an underscore", "<b>x" + v4 + "y _" + v4 + "_</b>", false},
		{"a host's name", "<b>app." + v4 + ".nip.io web1." + v4 + ".nip.io</b>", false},
		{"an IPv6 address in brackets", "<b>http://[" + v6 + "]:8080/</b>", false},
		{"an IPv6 address behind a word", "<b>v=spf1 ip6:" + v6 + " -all</b>", false},
		{"an IPv6 address and letters", "<b>" + v6 + "xx" + v6 + "ff00f</b>", false},
		{"the end of an IPv6 address, and a port", "<b>tcp ::ffff:" + v4 + ":8080</b>", false},
		{"an IPv6 network", "<b>LinkLocal: '" + net6 + "', others: `" + net6 + "`.</b>", false}, // as ipv6.ts of faker-js/faker has one
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, false, map[string]string{"hosts.txt": hosts, "icon.svg": c.line + "\n"})
			for range 2 {
				seen, old := r.readProj("icon.svg"), r.readReal("icon.svg")
				if shown := strings.Contains(seen, v4) || strings.Contains(seen, v6) || strings.Contains(seen, net6); shown != c.drawn {
					t.Errorf("the sandbox sees %q", seen)
				}
				edit := strings.NewReplacer("/>", ` fill="red"/>`, "</b>", " <!-- 1.5 --></b>")
				r.sandboxWrite("icon.svg", edit.Replace(seen))
				if got, want := r.readReal("icon.svg"), edit.Replace(old); got != want {
					t.Errorf("the real file has %q, want %q", got, want)
				}
				if es := r.bus.Recent(0); len(es) != 0 {
					t.Errorf("events: %+v", es)
				}
				r.relaunch(nil)
			}
		})
	}
}
