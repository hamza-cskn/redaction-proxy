package launch

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/marker"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// What discover finds goes into the store by detect's rule: a value of
// six characters is declared, one of four or five is a password that is
// matched as a whole token, one of three is left out, and a word of the
// list is not declared, though the file's own scrub still hides it where
// it is a value. What the user declared by hand is matched whatever it is.
// One that is there twice counts once.
func TestDiscoveredShortValuesAndWords(t *testing.T) {
	ws, state, dir := filepath.Join(t.TempDir(), "proj"), t.TempDir(), t.TempDir()
	write(t, ws+"/.env", "A_PASSWORD=Wq8zLm\nB_PASSWORD=k7Qz\nC_PASSWORD=zq7wk\nD_PASSWORD=x9Z\nE_PASSWORD=admin\nF_URL=postgres://app:secret@db.example.com/x\nG_PASSWORD=Wq8zLm\n")
	write(t, dir+"/declared.json", `["guest","Yb3n"]`)
	cfg := Config{Workspace: ws, StateDir: state, DeclaredFile: dir + "/declared.json"}
	found, err := cfg.discover(context.Background(), Deps{Log: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	var values []string
	for _, f := range found {
		values = append(values, f.Value)
	}
	if strings.Join(values, " ") != "Wq8zLm k7Qz zq7wk" {
		t.Fatalf("discovered %q", values)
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
	// A found value's origin is its file, and one the user said is no
	// secret is not registered again by the next launch.
	if e, ok := st.Find("k7Qz"); !ok || e.Ref != ".env" || e.Rule != "discover" {
		t.Errorf("origin of a found value: %+v", e.Ref)
	}
	if e, _ := st.Find("guest"); e.Ref != "declared" {
		t.Errorf("origin of a declared value: %+v", e.Ref)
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
	found2, _ := st.Find("k7Qz")
	if err := st.Exempt(found2.ID); err != nil {
		t.Fatal(err)
	}
	st.Flush()
	if _, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard); err != nil {
		t.Fatal(err)
	}
	if st, err = store.Open(filepath.Join(state, "store.bin"), make([]byte, 32), "c"); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Find("k7Qz"); ok {
		t.Error("an exempted value was registered again by the next launch")
	}
}

// An address under a name that reads like a secret's (SMTP_AUTH_USER) is
// hidden everywhere like the rest, by an address: a server that reads the
// setting checks it. A password or a key in an address's form is declared
// as any other.
func TestDiscoveredAddress(t *testing.T) {
	ws, state := filepath.Join(t.TempDir(), "proj"), t.TempDir()
	write(t, ws+"/.env", "SMTP_AUTH_USER=mailer@acme-tools.io\nAUTH_EMAIL_FROM=\"no-reply@acme-tools.io\"\n"+
		"SMTP_PASSWORD=Winter2024@acme-tools.io\nMAILER_SECRET=x7k2v9q@acme-tools.io\nAUTH_URL=smtp://web:Summer2024@acme-tools.io@smtp.acme-tools.io\n")
	cfg := Config{Workspace: ws, StateDir: state}
	found, err := cfg.discover(context.Background(), Deps{Log: io.Discard})
	if err != nil {
		t.Fatal(err)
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
	for value, address := range map[string]bool{
		"mailer@acme-tools.io": true, "no-reply@acme-tools.io": true,
		"Winter2024@acme-tools.io": false, "x7k2v9q@acme-tools.io": false, "Summer2024@acme-tools.io": false,
	} {
		res, err := eng.Redact("x "+value+".", detect.ProfileDefault, store.Origin{Source: store.SourceFile})
		if err != nil {
			t.Fatal(err)
		}
		e, ok := st.Find(value)
		if !ok || e.Rule != "discover" || e.Ref != ".env" || strings.Contains(res.Text, "acme-tools") {
			t.Errorf("%s: %q, origin %q %q: want it found at launch and hidden", value, res.Text, e.Rule, e.Ref)
		}
		if got := strings.HasSuffix(res.Text, "@"+standin.EmailDomain+"."); got != address {
			t.Errorf("%s becomes %q, want an address: %v", value, res.Text, address)
		}
	}
}

// The search at the start and the launcher's scrub follow the policy's mode: what only
// paranoid mode takes for a secret in .env is known then, and hidden in a mounted copy.
func TestDiscoverFollowsTheMode(t *testing.T) {
	ws, dir := filepath.Join(t.TempDir(), "acme_tiger"), t.TempDir()
	write(t, ws+"/.env", "DB_PASSWORD_FORMAT=Tiger2024\nTOKEN_LIMIT=4821733905\nAPP_NAME=Laravel\nBACKUPS=tiger,lion,Hunter2,Staple7\n")
	write(t, ws+"/appsettings.json", `{"Auth": {"SecretLabel": "Sunshine77"}}`)
	write(t, dir+"/settings", "it is Tiger2024 here\n")
	for _, mode := range []bool{false, true} {
		cfg := Config{Workspace: ws, StateDir: t.TempDir(), Mounts: map[string]string{"/etc/settings": dir + "/settings"}, Paranoid: mode}
		found, err := cfg.discover(context.Background(), Deps{Log: io.Discard})
		if err != nil {
			t.Fatal(err)
		}
		var values []string
		for _, f := range found {
			values = append(values, f.Value)
		}
		slices.Sort(values)
		want := ""
		if mode {
			want = "4821733905 Sunshine77 Tiger2024 tiger,lion,Hunter2,Staple7"
		}
		if got := strings.Join(values, " "); got != want {
			t.Errorf("paranoid %v: found %q, want %q", mode, got, want)
		}
		cfg.discovered = found
		sc, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(sc.files["/etc/settings"])
		if err != nil || strings.Contains(string(b), "Tiger2024") == mode {
			t.Errorf("paranoid %v: the mounted copy: %q, %v", mode, b, err)
		}
	}
}

// The launcher names the keys whose stand-in looks like a key too, and no other secret.
func TestKeysAreTold(t *testing.T) {
	ws, state := filepath.Join(t.TempDir(), "proj"), t.TempDir()
	key := testkit.Entropy(32, 61)
	write(t, ws+"/.env", "JWT_SECRET="+key+"\nDB_PASSWORD="+testkit.Entropy(20, 62)+"\nAPI_TOKEN="+testkit.Entropy(40, 63)+"\n")
	cfg := Config{Workspace: ws, StateDir: state}
	var err error
	if cfg.discovered, err = cfg.discover(context.Background(), Deps{Log: io.Discard}); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	if _, err := scrubAll(cfg, make([]byte, 32), "c", proxyCA(t), func(string) string { return "" }, &log); err != nil {
		t.Fatal(err)
	}
	if s := log.String(); !strings.Contains(s, "form: JWT_SECRET. ") || !strings.Contains(s, `begins with "`+standin.KeyHead+`" is a stand-in`) || strings.Contains(s, key) {
		t.Errorf("%q", s)
	}
}
