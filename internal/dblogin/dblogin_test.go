package dblogin

import (
	"bytes"
	"io"
	"log/slog"
	"net/url"
	"path/filepath"
	"testing"

	"redactproxy/internal/database"
	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// A password that stands beside its server's address (store.Login) logs in there with no
// question, as one from a URL does, and to another host it waits for the user.
func TestLoginBesideItsHost(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{7}, 32), "rp-test")
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := Passwords{Face: "postgres", Engine: detect.New(st, detect.Config{}), Store: st, Log: log}
	for i, position := range []string{store.Login, "auth", "header"} {
		pw := testkit.Entropy(24, 2400+uint64(i))
		mk, err := st.Register(pw, marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"})
		if err != nil {
			t.Fatal(err)
		}
		id := marker.FindAll(mk)[0].ID
		st.Bind(id, store.Binding{Host: "db.test", Position: position, Ref: ".env"})
		got, err := p.Resolve(mk, "db.test", 5432)
		if goes := position != "header"; goes != (err == nil) || goes && got.Value != pw {
			t.Errorf("%s: a login to its host: %v", position, err)
		}
		waiting := len(st.Pending())
		if _, err := p.Resolve(mk, "other.test", 5432); err == nil {
			t.Errorf("%s: a login to another host got the password", position)
		} else if ps := st.Pending(); len(ps) != waiting+1 || ps[waiting].Host != "other.test" {
			t.Errorf("%s: another host is not asked about: %+v", position, ps)
		}
	}
}

// The user's own computer is one server under several names, and another one at each port. A
// password goes to the port that it is for, by any name; at another the user is asked, and
// so they are once about one that an earlier version bound to no port.
func TestLoginToTheUsersComputer(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{7}, 32), "rp-test")
	if err != nil {
		t.Fatal(err)
	}
	p := Passwords{Face: "postgres", Engine: detect.New(st, detect.Config{}), Store: st, Log: slog.New(slog.DiscardHandler)}
	password := func(seed uint64, host, position string) string {
		mk, err := st.Register(testkit.Entropy(24, seed), marker.Password, store.Origin{Source: store.SourceFile, Ref: ".env"})
		if err != nil {
			t.Fatal(err)
		}
		st.Bind(marker.FindAll(mk)[0].ID, store.Binding{Host: host, Position: position, Ref: ".env"})
		return mk
	}
	own, other := password(2460, "localhost:15433", store.Login), password(2450, "db.test", store.Login)
	old, inURL := password(2461, "localhost", store.Login), password(2462, "localhost", position)
	for _, name := range append([]string{"127.0.0.2", "::"}, database.LocalNames...) {
		if _, err := p.Resolve(own, name, 15433); err != nil {
			t.Errorf("%s: its own port: %v", name, err)
		}
		for what, mk := range map[string]string{"another port's": own, "another server's": other, "an old one": old, "an old one of a URL": inURL} {
			if _, err := p.Resolve(mk, name, 5432); err == nil {
				t.Errorf("%s:5432 has the password, %s", name, what)
			}
		}
	}
	for _, to := range []string{"db.test", "localhost.test", "127.0.0.1.test", "10.0.0.1"} {
		if _, err := p.Resolve(own, to, 15433); err == nil {
			t.Errorf("%s has the password", to)
		}
	}
	for range 4 { // one question for each, by whatever name the program came
		if ps := st.Pending(); ps[0].Host != "localhost:5432" {
			t.Fatalf("asked about %q", ps[0].Host)
		} else if err := st.Decide(0, true); err != nil {
			t.Fatal(err)
		}
	}
	for _, mk := range []string{own, old, inURL} {
		if _, err := p.Resolve(mk, "::1", 5432); err != nil {
			t.Errorf("after a yes: %v", err)
		}
		if _, err := p.Resolve(mk, "::1", 6379); err == nil {
			t.Error("the yes was for one port, and another has the password")
		}
	}
}

// A project has a password in .env as it is, and in a URL in escapes. Either marker logs in
// where one of them belongs, with what a program reads; to another server neither does, and
// the user is asked once for both.
func TestLoginWithEitherForm(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "store.bin"), bytes.Repeat([]byte{7}, 32), "rp-test")
	if err != nil {
		t.Fatal(err)
	}
	p := Passwords{Face: "postgres", Engine: detect.New(st, detect.Config{}), Store: st, Log: slog.New(slog.DiscardHandler)}
	pw := testkit.Entropy(9, 2410) + "/" + testkit.Entropy(8, 2411) + "@%41"
	inURL := url.QueryEscape(pw)
	if _, err := p.Engine.RedactFile("app.yml", "db:\n  password: "+pw+"\n  url: postgres://app:"+inURL+"@db.test/app\n", detect.ProfileDefault,
		store.Origin{Source: store.SourceFile, Ref: "app.yml"}); err != nil {
		t.Fatal(err)
	}
	text, _ := st.Find(inURL)
	st.Bind(text.ID, store.Binding{Host: "db.test", Position: "auth", Ref: "app.yml"}) // as of a session from before
	for name, v := range map[string]string{"as it is": pw, "in escapes": inURL} {
		e, ok := st.Find(v)
		if !ok {
			t.Fatalf("%s: not in the store", name)
		}
		if got, err := p.Resolve(e.Marker(), "db.test", 5432); err != nil || got.Value != pw {
			t.Errorf("%s: the server of the URL gets %q, %v; want %q", name, got.Value, err, pw)
		}
		if got, err := p.Resolve(e.Marker(), "other.test", 5432); err == nil {
			t.Errorf("%s: another server gets %q", name, got.Value)
		}
	}
	if ps := st.Pending(); len(ps) != 1 || ps[0].Host != "other.test" {
		t.Errorf("the user is asked about %+v", ps)
	}
	if err := st.Decide(0, false); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{pw, inURL} {
		e, _ := st.Find(v)
		if got, err := p.Resolve(e.Marker(), "other.test", 5432); err == nil || len(st.Pending()) != 0 {
			t.Errorf("the user said no, and the other server gets %q, or they are asked again: %+v", got.Value, st.Pending())
		}
	}
}
