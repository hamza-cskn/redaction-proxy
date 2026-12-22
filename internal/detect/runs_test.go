package detect

import (
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
)

// Each loop of runs.go finds what the expression beside it finds, in what is
// near to a match: runs a byte short or long, padding, words and hex next to
// each other, broken escapes, bytes that are no UTF-8.
func TestLoopsFindWhatTheExpressionsDo(t *testing.T) {
	pieces := []string{"=", "==", "===", " ", "\t", "\n", "\r\n", "\v", "\f", "\"", "'", "<", ">", "</", "</b>", "<b>", "<b c=\"d\">", "-", "- ", "--", "_", ".", "+", "/", ":", ": ", " = ",
		"key", "KEY=", "a.b-c_d: ", "%", "%%", "%4", "%41", "%c3%a9", "%zz", "%20", "\\", "\\\\", "\\u", "\\u00", "\\u0041", "\\x4", "\\x41", "\\U0041", "\\n", "g", "é", "ß", "\xff", "\xc3", "\x00", "́", "K", "0", "f", "F"}
	sets := []string{"0123456789abcdef", "0123456789ABCDEFabcdef", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", growB64, growB64[:62] + "-_"}
	text := func(r *rand.Rand) string {
		var b strings.Builder
		for range 1 + r.IntN(12) {
			switch r.IntN(4) {
			case 0: // about as long as the shortest run, or twice as long
				of := sets[r.IntN(len(sets))]
				for range minRun*(1+r.IntN(2)) - 2 + r.IntN(5) {
					b.WriteByte(of[r.IntN(len(of))])
				}
			case 1:
				b.WriteString(strings.Repeat(pieces[r.IntN(len(pieces))], 1+r.IntN(5)))
			default:
				b.WriteString(pieces[r.IntN(len(pieces))])
			}
		}
		return b.String()
	}
	found := map[string]int{}
	compare := func(name string, q quickRE, s string) {
		if q.all != nil {
			got, want := q.FindAllStringIndex(s, -1), q.Regexp.FindAllStringIndex(s, -1)
			if len(got)+len(want) > 0 && !reflect.DeepEqual(got, want) {
				t.Fatalf("%s in %q: %v, want %v", name, s, got, want)
			}
			found[name] += len(want)
			return
		}
		got, want := q.FindStringIndex(s), q.Regexp.FindStringIndex(s)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s in %q: %v, want %v", name, s, got, want)
		}
		if want != nil && want[1] > want[0] {
			found[name]++
		}
	}
	r := rand.New(rand.NewPCG(7, 1))
	const n = 60000
	for range n {
		s := text(r)
		for name, q := range map[string]quickRE{"b64Cand": b64Cand, "b64URLCand": b64URLCand, "hexCand": hexCand, "pctCand": pctCand, "escCand": escCand} {
			compare(name, q, s)
		}
		for name, q := range map[string]quickRE{"blockOpen": blockOpen, "blockClose": blockClose} {
			compare(name, q, s)
			compare(name, q, strings.TrimSpace(s))
		}
	}
	for _, name := range []string{"b64Cand", "b64URLCand", "hexCand", "pctCand", "escCand", "blockOpen", "blockClose"} {
		if found[name] < n/50 {
			t.Errorf("%s found only %d", name, found[name])
		}
	}
}
