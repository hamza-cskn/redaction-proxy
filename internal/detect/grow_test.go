package detect

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
	"redactproxy/internal/testkit"
)

// The matcher that takes up new values one by one finds what one built of
// all values finds, in the same order, whatever was registered how: values
// that share pieces or hold each other, short ones, JSON documents, a value
// matched only later, one declared later, one taken out.
func TestGrownMatcherIsTheBuiltOne(t *testing.T) {
	fulls, grown := 0, 0
	for seed := range uint64(60) {
		r := rand.New(rand.NewPCG(seed, 1))
		e := engines(t)()
		var vals, ids []string
		types := []marker.Type{marker.Password, marker.Token, marker.APIKey, marker.Email, marker.IP, marker.Hostname, marker.JWT, marker.PrivateKey, marker.Certificate}
		value := func() string {
			switch n := r.IntN(12); {
			case n == 0 && len(vals) > 0: // holds another
				return testkit.Entropy(5, r.Uint64()) + vals[r.IntN(len(vals))] + testkit.Entropy(r.IntN(20)+1, r.Uint64())
			case n == 1 && len(vals) > 0: // a part of another
				v := vals[r.IntN(len(vals))]
				i := r.IntN(len(v))
				return v[i:min(len(v), i+4+r.IntN(30))]
			case n == 2: // short: matched as a token
				return testkit.Entropy(4+r.IntN(2), r.Uint64())
			case n == 3:
				return "user" + fmt.Sprint(r.IntN(50)) + "@example.org"
			case n == 4: // a JSON document, maybe with a known value in it
				in := testkit.Entropy(12, r.Uint64())
				if len(vals) > 0 && r.IntN(2) == 0 {
					in = vals[r.IntN(len(vals))]
				}
				return `{"user":"app","password":"` + jsonEscape(in, false) + `","n":"` + testkit.Entropy(20, r.Uint64()) + `"}`
			case n == 5:
				return "a\"b\\c<é>\n" + testkit.Entropy(r.IntN(30)+1, r.Uint64())
			case n == 6:
				return b64("deploy:" + testkit.Entropy(20, r.Uint64()))
			case n == 7: // two values with one long part
				return testkit.Entropy(40, uint64(r.IntN(3))) + testkit.Entropy(r.IntN(12)+1, r.Uint64())
			}
			return testkit.Entropy(6+r.IntN(80), r.Uint64())
		}
		text := func() string {
			var b strings.Builder
			for range 6 {
				b.WriteString([]string{" ", "\n", "x", "", "\"", "é"}[r.IntN(6)])
				if len(vals) == 0 {
					continue
				}
				v := vals[r.IntN(len(vals))]
				switch r.IntN(6) {
				case 0:
					v = v[r.IntN(len(v)):]
				case 1:
					f := encodedForms(v)
					if len(f) > 0 {
						v = f[r.IntN(len(f))]
					}
				case 2:
					v = b64(testkit.Entropy(r.IntN(4), r.Uint64()) + v + testkit.Entropy(r.IntN(4), r.Uint64()))
				case 3:
					v = testkit.Entropy(r.IntN(8), r.Uint64())
				}
				b.WriteString(v)
			}
			return b.String()
		}
		for range 60 {
			switch n := r.IntN(20); {
			case n == 0 && len(ids) > 0:
				e.store.Exempt(ids[r.IntN(len(ids))]) // may be gone already
			case n == 1 && len(vals) > 0: // declared later
				e.store.Register(vals[r.IntN(len(vals))], marker.Declared, store.Origin{Source: store.SourceUser})
			case n == 2 && len(vals) > 0: // matched from now on
				e.store.Register(vals[r.IntN(len(vals))], marker.Token, store.Origin{Source: store.SourceFile})
			default:
				v := value()
				mk, err := e.store.Register(v, types[r.IntN(len(types))], store.Origin{Source: store.SourceFile, Unmatched: r.IntN(6) == 0})
				if err != nil {
					t.Fatal(err)
				}
				vals, ids = append(vals, v), append(ids, marker.FindAll(mk)[0].ID)
			}
			if r.IntN(3) == 0 {
				continue // several values between two scans
			}
			got, want := e.knownValues(), buildKnown(e.store.Entries(), e.store.Version())
			if got.more == nil {
				fulls++
			} else {
				grown++
			}
			for range 8 {
				s := text()
				if g, w := got.find(s), want.find(s); !reflect.DeepEqual(g, w) {
					t.Fatalf("seed %d: %q:\ngot  %+v\nwant %+v", seed, s, g, w)
				}
				gs, ws, chunk := &KnownScanner{k: got}, &KnownScanner{k: want}, 1+r.IntN(20)
				for i := 0; i < len(s); i += chunk {
					c := []byte(s[i:min(len(s), i+chunk)])
					if g, w := gs.Write(c), ws.Write(c); !reflect.DeepEqual(g, w) || gs.Safe() != ws.Safe() {
						t.Fatalf("seed %d: stream %q: got %+v safe %d, want %+v safe %d", seed, s, g, gs.Safe(), w, ws.Safe())
					} else if g != nil {
						break
					}
				}
				if g, w := gs.End(), ws.End(); !reflect.DeepEqual(g, w) {
					t.Fatalf("seed %d: end of %q: got %+v want %+v", seed, s, g, w)
				}
			}
		}
	}
	if fulls < 100 || grown < 100 {
		t.Fatalf("%d builds of all, %d grown: the test compares nothing", fulls, grown)
	}
	t.Logf("%d builds of all, %d grown", fulls, grown)
}
