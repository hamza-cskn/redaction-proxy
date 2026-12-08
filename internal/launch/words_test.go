package launch

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// What discover finds goes into the store by detect's rule: a value of
// six characters is declared, one of four or five is a password that is
// matched as a whole token, one of three is left out, and a word of the
// list is not declared, though the file's own scrub still hides it where
// it is a value. What the user declared by hand is matched whatever it is.
func TestDiscoveredShortValuesAndWords(t *testing.T) {
	ws, state, dir := filepath.Join(t.TempDir(), "proj"), t.TempDir(), t.TempDir()
	write(t, ws+"/.env", "A_PASSWORD=Wq8zLm\nB_PASSWORD=k7Qz\nC_PASSWORD=zq7wk\nD_PASSWORD=x9Z\nE_PASSWORD=admin\nF_URL=postgres://app:secret@db.example.com/x\n")
	write(t, dir+"/declared.json", `["guest","Yb3n"]`)
	cfg := Config{Workspace: ws, StateDir: state, DeclaredFile: dir + "/declared.json"}
	found, err := cfg.discover(context.Background(), Deps{Log: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(found, " ") != "Wq8zLm k7Qz zq7wk" {
		t.Fatalf("discovered %q", found)
	}
	cfg.discovered = found
	if _, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(state, "store.bin"), make([]byte, 32), "c")
	if err != nil {
		t.Fatal(err)
	}
	eng := detect.New(st, detect.Config{})
	types := map[string]marker.Type{}
	for _, e := range st.Entries() {
		types[e.Value] = e.Type
	}
	if types["Wq8zLm"] != marker.Declared || types["k7Qz"] != marker.Password || types["zq7wk"] != marker.Password || types["guest"] != marker.Declared {
		t.Errorf("types in the store: %v", len(types))
	}
	for text, want := range map[string]bool{
		"xWq8zLmy": true, "pin k7Qz.": true, "xk7Qzy": false, "(zq7wk)": true, "zq7wk1": false, "x9Z": false,
		"the admin": false, "a secret": false, "guests": true, "xYb3ny": true,
	} {
		if got := len(eng.KnownHits(text)) > 0; got != want {
			t.Errorf("%q: matched %v, want %v", text, got, want)
		}
	}
}
