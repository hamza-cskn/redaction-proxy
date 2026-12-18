package detect

import (
	"bufio"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"redactproxy/internal/marker"
	"redactproxy/internal/store"
)

// Measurements of the key rules, run by tools/cl100k/measure.sh. Both are
// skipped unless their environment variable is set.

// corpusKinds are the source files a corpus is counted by.
var corpusKinds = map[string]string{
	".go": "go", ".py": "python", ".js": "js/ts", ".mjs": "js/ts", ".cjs": "js/ts", ".jsx": "js/ts",
	".ts": "js/ts", ".tsx": "js/ts", ".java": "java", ".rb": "ruby", ".php": "php",
}

// TestMeasureCorpus scans every source file under the directories of
// REDACT_CORPUS (a path list) and prints the findings per 1000 lines by
// language. The corpus is code without secrets, so each is a false
// positive. REDACT_CORPUS_DUMP names a file that gets one line per finding.
func TestMeasureCorpus(t *testing.T) {
	roots := filepath.SplitList(os.Getenv("REDACT_CORPUS"))
	if len(roots) == 0 {
		t.Skip("REDACT_CORPUS is not set")
	}
	e, _ := newEngine(t, Config{})
	type count struct {
		files, lines, hits, matched int
		rules                       map[string]int
	}
	counts := map[string]*count{}
	var dump *bufio.Writer
	if p := os.Getenv("REDACT_CORPUS_DUMP"); p != "" {
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		dump = bufio.NewWriter(f)
		defer dump.Flush()
	}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				if d != nil && d.IsDir() && d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			kind := corpusKinds[filepath.Ext(path)]
			if kind == "" {
				return nil
			}
			if kind == "go" && strings.HasSuffix(path, "_test.go") {
				kind = "go tests"
			}
			b, err := os.ReadFile(path)
			if err != nil || len(b) > 1<<20 {
				return nil
			}
			c := counts[kind]
			if c == nil {
				c = &count{rules: map[string]int{}}
				counts[kind] = c
			}
			text := string(b)
			c.files++
			c.lines += strings.Count(text, "\n")
			for _, f := range e.Scan(text, ProfileDefault) {
				c.hits++
				c.rules[f.Rule+"/"+string(f.Type)]++
				if !f.plain {
					c.matched++
				}
				if dump != nil {
					fmt.Fprintf(dump, "%s\t%d\t%s\t%s\t%v\t%q\n", path, f.Start, f.Rule, f.Type, f.plain, f.Value)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	kinds := make([]string, 0, len(counts))
	for k := range counts {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	total := &count{rules: map[string]int{}}
	t.Logf("%-10s %6s %8s %6s %8s %8s %9s", "language", "files", "lines", "hits", "/1000", "matched", "/1000")
	row := func(name string, c *count) {
		t.Logf("%-10s %6d %8d %6d %8.2f %8d %9.2f", name, c.files, c.lines, c.hits,
			1000*float64(c.hits)/float64(max(c.lines, 1)), c.matched, 1000*float64(c.matched)/float64(max(c.lines, 1)))
	}
	for _, k := range kinds {
		c := counts[k]
		row(k, c)
		total.files, total.lines, total.hits, total.matched = total.files+c.files, total.lines+c.lines, total.hits+c.hits, total.matched+c.matched
		for r, n := range c.rules {
			total.rules[r] += n
		}
	}
	row("all", total)
	rules := make([]string, 0, len(total.rules))
	for r := range total.rules {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return total.rules[rules[i]] > total.rules[rules[j]] })
	for _, r := range rules {
		t.Logf("  %6d %s", total.rules[r], r)
	}
}

// labelled is one kind of secret of the recall set: n values made by gen.
type labelled struct {
	kind string
	gen  func(r *rand.Rand) string
}

func randFrom(alphabet string, n int) func(*rand.Rand) string {
	return func(r *rand.Rand) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[r.Intn(len(alphabet))]
		}
		return string(b)
	}
}

func oneOf(vs ...string) func(*rand.Rand) string {
	i := 0
	return func(*rand.Rand) string { i++; return vs[(i-1)%len(vs)] }
}

const (
	hexDigits = "0123456789abcdef"
	lowerNum  = "abcdefghijklmnopqrstuvwxyz0123456789"
	alnum     = lowerNum + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

var diceWords = strings.Fields("correct horse battery staple orange window river candle purple monkey garden silver rocket planet coffee winter")

var labelledKinds = []labelled{
	{"hex 32", randFrom(hexDigits, 32)},
	{"hex 40", randFrom(hexDigits, 40)},
	{"hex 64", randFrom(hexDigits, 64)},
	{"base64 40", randFrom(alnum+"+/", 40)},
	{"base64url 43", randFrom(alnum+"-_", 43)},
	{"alnum 20", randFrom(alnum, 20)},
	{"alnum 32", randFrom(alnum, 32)},
	{"lower+digits 16", randFrom(lowerNum, 16)},
	{"lower+digits 24", randFrom(lowerNum, 24)},
	{"upper+digits 20", randFrom("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 20)},
	{"digits 12", randFrom("0123456789", 12)},
	{"uuid", func(r *rand.Rand) string {
		h := randFrom(hexDigits, 32)(r)
		return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	}},
	{"random password 12", randFrom(alnum+"!@#%^&*-_+", 12)},
	{"random password 20", randFrom(alnum+"!@#%^&*-_+", 20)},
	{"random letters 10", randFrom("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", 10)},
	{"passphrase 4 words", func(r *rand.Rand) string {
		w := make([]string, 4)
		for i := range w {
			w[i] = diceWords[r.Intn(len(diceWords))]
		}
		return strings.Join(w, "-")
	}},
	{"weak human password", oneOf("Summer2024!", "P@ssw0rd123", "Welcome1", "letmein123", "qwerty123!", "iloveyou2",
		"Dragon#99", "hunter2", "Tr0ub4dor&3", "MyDog$Name1", "Winter2023", "football1", "Monkey123!", "trustno1",
		"Liverpool2020", "baseball9", "Sunshine1!", "Company@2024", "abc123xyz", "Istanbul34!")},
	{"word password", oneOf("sunshine", "dragonfly", "football", "liverpool", "superman", "princess", "starwars", "whatever")},
}

// labelledKeys are the keys of the recall set, with the type a value under
// each is found as.
var labelledKeys = []struct {
	key string
	typ marker.Type
}{
	{"password", marker.Password}, {"DB_PASSWORD", marker.Password}, {"api_key", marker.APIKey},
	{"SECRET_KEY", marker.APIKey}, {"auth_token", marker.Token}, {"client_secret", marker.APIKey},
}

// labelledForms are the places of the recall set: %[1]s is the key,
// %[2]s the value.
var labelledForms = []string{
	"%[1]s=%[2]s\n",
	"  %[1]s: %[2]s\n",
	"{\"%[1]s\": \"%[2]s\"}\n",
	"\t%[1]s = \"%[2]s\"\n",
	"<%[1]s>%[2]s</%[1]s>\n",
}

// TestMeasureRecall prints how many of a labelled set of secrets, each
// under a secret's key, the detector finds: whole, and as a value that is
// matched everywhere (no plain word). The set is the same in every run.
func TestMeasureRecall(t *testing.T) {
	if os.Getenv("REDACT_RECALL") == "" {
		t.Skip("REDACT_RECALL is not set")
	}
	e, _ := newEngine(t, Config{})
	r := rand.New(rand.NewSource(1))
	t.Logf("%-22s %-9s %5s %6s %8s", "kind", "type", "n", "found", "matched")
	total, totalFound, totalMatched := 0, 0, 0
	var missed []string
	for _, k := range labelledKinds {
		byType := map[marker.Type][3]int{}
		for range 20 {
			v := k.gen(r)
			for _, key := range labelledKeys {
				for _, form := range labelledForms {
					text := "# settings\n" + fmt.Sprintf(form, key.key, v) + "# end\n"
					at := strings.Index(text, v)
					c := byType[key.typ]
					c[0]++
					found := false
					for _, f := range e.Scan(text, ProfileDefault) {
						if f.Start <= at && f.End >= at+len(v) {
							found = true
							c[1]++
							if !f.plain {
								c[2]++
							}
							break
						}
					}
					if !found {
						missed = append(missed, fmt.Sprintf("%s: %q", k.kind, strings.TrimSpace(fmt.Sprintf(form, key.key, v))))
					}
					byType[key.typ] = c
				}
			}
		}
		for _, typ := range []marker.Type{marker.Password, marker.APIKey, marker.Token} {
			c := byType[typ]
			t.Logf("%-22s %-9s %5d %6d %8d", k.kind, typ, c[0], c[1], c[2])
			total, totalFound, totalMatched = total+c[0], totalFound+c[1], totalMatched+c[2]
		}
	}
	t.Logf("%-22s %-9s %5d %6d %8d", "all", "", total, totalFound, totalMatched)
	if p := os.Getenv("REDACT_RECALL_MISSED"); p != "" {
		if err := os.WriteFile(p, []byte(strings.Join(missed, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// corpusFiles calls fn with each source file under the directories of
// REDACT_CORPUS, as TestMeasureCorpus reads them.
func corpusFiles(t *testing.T, fn func(path, text string)) {
	for _, root := range filepath.SplitList(os.Getenv("REDACT_CORPUS")) {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				if d != nil && d.IsDir() && d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if corpusKinds[filepath.Ext(path)] == "" {
				return nil
			}
			if b, err := os.ReadFile(path); err == nil && len(b) <= 1<<20 {
				fn(path, string(b))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// TestMeasurePropagation prints what registering a name Unmatched (named)
// saves in the corpus of REDACT_CORPUS: the names the key rules find
// there, and how often each stands elsewhere in the corpus, where it
// would be a marker were it a known value.
func TestMeasurePropagation(t *testing.T) {
	if os.Getenv("REDACT_CORPUS") == "" {
		t.Skip("REDACT_CORPUS is not set")
	}
	e, st := newEngine(t, Config{})
	found := map[string]int{}
	types := map[string]marker.Type{}
	foundFiles := map[string]bool{}
	places := 0
	corpusFiles(t, func(path, text string) {
		for _, f := range e.Scan(text, ProfileDefault) {
			if named(f.Rule, f.Type, f.Value) {
				found[f.Value]++
				types[f.Value] = f.Type
				foundFiles[path] = true
				places++
			}
		}
	})
	for v, typ := range types {
		if _, err := st.Register(v, typ, store.Origin{Source: store.SourceFile, Rule: "assignment"}); err != nil {
			t.Fatal(err)
		}
	}
	known := map[string]int{}
	files, lines, total := 0, 0, 0
	corpusFiles(t, func(path, text string) {
		lines += strings.Count(text, "\n")
		n := 0
		for _, f := range e.Scan(text, ProfileDefault) {
			if f.Rule == "known-value" {
				known[f.Value]++
				n++
			}
		}
		total += n
		if n > 0 && !foundFiles[path] {
			files++
		}
	})
	t.Logf("names found by the key rules: %d places, %d values, in %d files", places, len(found), len(foundFiles))
	t.Logf("as known values: %d places in all, %d of them elsewhere (%.2f per 1000 lines), %d other files", total, total-places,
		1000*float64(total-places)/float64(max(lines, 1)), files)
	vs := make([]string, 0, len(known))
	for v := range known {
		vs = append(vs, v)
	}
	sort.Slice(vs, func(i, j int) bool { return known[vs[i]] > known[vs[j]] })
	for _, v := range vs[:min(len(vs), 15)] {
		t.Logf("  %6d %q", known[v], v)
	}
}
