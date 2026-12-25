package standin

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// key registers value and returns its marker ID and its stand-in as a key.
func key(t *testing.T, st *store.Store, value string) (id, a string) {
	t.Helper()
	mk, err := st.Register(value, marker.APIKey, store.Origin{Source: store.SourceFile, Ref: ".env"})
	if err != nil {
		t.Fatal(err)
	}
	id = marker.FindAll(mk)[0].ID
	a, ok := Key(st, id, value)
	if !ok {
		t.Fatalf("no stand-in for %q", value)
	}
	return id, a
}

func hexKey(n int, seed uint64) string {
	return hex.EncodeToString([]byte(testkit.Entropy(n, seed)))[:n]
}

// A key's stand-in passes the checks that the key passes, and says nothing of it but its
// length and the kinds of its characters.
func TestKeyForm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	st := open(t, path)
	b64 := base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(32, 1)))
	for _, c := range []struct{ value, form string }{
		{hexKey(64, 2), `^[0-9a-f]{64}$`},
		{hexKey(40, 3), `^[0-9a-f]{40}$`},
		{strings.ToUpper(hexKey(32, 4)), `^[0-9A-F]{32}$`},
		{"0x" + hexKey(64, 5), `^0x[0-9a-f]{64}$`},
		{strings.Repeat("0123456789", 4)[:32], `^[0-9a-f]{32}$`},
		{testkit.Entropy(64, 6), `^[A-Za-z0-9]{64}$`},
		{testkit.Entropy(32, 7), `^[A-Za-z0-9]{32}$`},
		{testkit.Entropy(15, 8), `^[A-Za-z0-9]{15}$`},
		{b64, `^[A-Za-z0-9]{43}=$`},
		{testkit.Entropy(30, 9) + "+/" + testkit.Entropy(32, 10), `^[A-Za-z0-9]{64}$`},
		{"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", `^[A-Z2-7]{32}$`},
		{"a sentence that is as long as a key has to be, and longer than that", `^[a-z]{67}$`},
	} {
		id, a := key(t, st, c.value)
		if !regexp.MustCompile(c.form).MatchString(a) || !strings.Contains(strings.ToLower(a), KeyHead) {
			t.Errorf("%q has the stand-in %q, want %s", c.value, a, c.form)
		}
		if strings.Contains(a, id[:12]) {
			t.Errorf("%q shows its marker ID", a)
		}
		testkit.AssertNoLeak(t, a, "the stand-in", c.value, c.value[len(c.value)/2:][:7])
		if again, _ := Key(st, id, c.value); again != a {
			t.Errorf("%q, then %q", a, again)
		}
	}
	id, a := key(t, st, b64)
	if b, err := base64.StdEncoding.Strict().DecodeString(a); err != nil || len(b) != 32 {
		t.Errorf("%q decodes to %d bytes (%v)", a, len(b), err)
	}
	// After a restart it is the same one, and found.
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	st = open(t, path)
	if err := Check(st); err != nil {
		t.Error(err)
	}
	if ms := FindAll(st, "K="+a); len(ms) != 1 || ms[0].ID != id {
		t.Errorf("not found after a restart: %v", ms)
	}
	// Nobody without the store's key can make the stand-in of a guess.
	other, err := store.Open(filepath.Join(t.TempDir(), "s"), []byte(strings.Repeat("j", 32)), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if _, o := key(t, other, b64); o == a {
		t.Error("another store has the same stand-in")
	}
}

// Shorter ones would be in a text by chance: their marker stays.
func TestKeyTooShort(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	for _, v := range []string{testkit.Entropy(KeyMin-1, 1), hexKey(KeyMinHex-1, 2), testkit.Entropy(KeyMin-2, 3) + "==", testkit.Entropy(KeyMax+1, 4)} {
		mk, _ := st.Register(v, marker.APIKey, store.Origin{})
		if a, ok := Key(st, marker.FindAll(mk)[0].ID, v); ok {
			t.Errorf("%q has the stand-in %q", v, a)
		}
	}
}

// The stand-in is found wherever the marker is, and nothing else is.
func TestKeyFound(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	short, long := testkit.Entropy(15, 21), hexKey(64, 22)
	b64 := base64.StdEncoding.EncodeToString([]byte(testkit.Entropy(32, 23)))
	for _, v := range []string{short, long, b64, "0x" + hexKey(64, 24), strings.ToUpper(hexKey(40, 25))} {
		id, a := key(t, st, v)
		body := strings.TrimRight(a, "=")
		for _, c := range []struct{ text, found, real string }{
			{"K=" + a + "\n", a, v},
			{`{"k":"` + a + `"}`, a, v},
			{"ab" + a + "9z", a, v},
			{"x-" + strings.ToUpper(body) + ".", strings.ToUpper(body), strings.TrimRight(v, "=")},
			{"x-" + strings.ToLower(body) + ".", strings.ToLower(body), strings.TrimRight(v, "=")},
			{"?k=" + url.QueryEscape(a) + "&b=1", url.QueryEscape(a), url.QueryEscape(v)},
			{"user:" + body + "@host", body, strings.TrimRight(v, "=")},
		} {
			if strings.HasPrefix(a, "0x") && strings.Contains(c.text, "0X") {
				continue // nobody writes that
			}
			ms := FindAll(st, c.text)
			if len(ms) != 1 || ms[0].ID != id || c.text[ms[0].Start:ms[0].End] != c.found {
				t.Errorf("%q: found %v, want %q", c.text, ms, c.found)
			} else if got := Spelled(c.found, v); got != c.real {
				t.Errorf("%q stands for %q, want %q", c.found, got, c.real)
			} else if !IsKey(c.text, ms[0]) {
				t.Errorf("%q is no key's", c.found)
			}
		}
		// Cut short it is no way to the value, but known for what it is.
		if cut := "log: " + a[:KeyMin+2] + "..."; len(body) > KeyMin+2 {
			if ms := FindAll(st, cut); len(ms) != 0 {
				t.Errorf("%q: %v", cut, ms)
			}
			if sp := CutKeys(st, cut); len(sp) != 1 || cut[sp[0][0]:sp[0][1]] != a[:KeyMin+2] {
				t.Errorf("%q: %v", cut, sp)
			}
		}
		if ms := FindAll(st, a+a); len(ms) != 2 {
			t.Errorf("two in a row: %v", ms)
		}
	}
	for _, text := range []string{"the facade pattern", "facadeFactoryBuilder.create()", "FACADE_ACCESSOR", "facade" + testkit.Entropy(58, 26), "facade" + hexKey(58, 27)} {
		if ms, cut := FindAll(st, text), CutKeys(st, text); len(ms)+len(cut) != 0 {
			t.Errorf("%q: %v %v", text, ms, cut)
		}
	}
}

// A value that was exempted takes its stand-in with it.
func TestKeyExempted(t *testing.T) {
	st := open(t, filepath.Join(t.TempDir(), "s"))
	id, a := key(t, st, hexKey(64, 31))
	if err := st.Exempt(id); err != nil {
		t.Fatal(err)
	}
	if ms := FindAll(st, a); len(ms) != 0 {
		t.Errorf("found: %v", ms)
	}
}
