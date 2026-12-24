package dblogin

import (
	"bytes"
	"io"
	"log/slog"
	"net/url"
	"path/filepath"
	"testing"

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
		got, err := p.Resolve(mk, "db.test")
		if goes := position != "header"; goes != (err == nil) || goes && got.Value != pw {
			t.Errorf("%s: a login to its host: %v", position, err)
		}
		waiting := len(st.Pending())
		if _, err := p.Resolve(mk, "other.test"); err == nil {
			t.Errorf("%s: a login to another host got the password", position)
		} else if ps := st.Pending(); len(ps) != waiting+1 || ps[waiting].Host != "other.test" {
			t.Errorf("%s: another host is not asked about: %+v", position, ps)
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
		if got, err := p.Resolve(e.Marker(), "db.test"); err != nil || got.Value != pw {
			t.Errorf("%s: the server of the URL gets %q, %v; want %q", name, got.Value, err, pw)
		}
		if got, err := p.Resolve(e.Marker(), "other.test"); err == nil {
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
		if got, err := p.Resolve(e.Marker(), "other.test"); err == nil || len(st.Pending()) != 0 {
			t.Errorf("the user said no, and the other server gets %q, or they are asked again: %+v", got.Value, st.Pending())
		}
	}
}
