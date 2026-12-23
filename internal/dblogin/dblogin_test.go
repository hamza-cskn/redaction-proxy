package dblogin

import (
	"bytes"
	"io"
	"log/slog"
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
