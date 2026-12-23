package detect

import (
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"redactproxy/internal/marker"
	"redactproxy/internal/testkit"
)

// seedPhrase returns the words of a phrase as a wallet makes one.
func seedPhrase(n int, seed uint64) []string {
	r := rand.New(rand.NewPCG(seed, 77))
	key := make([]byte, n/3*4)
	for i := range key {
		key[i] = byte(r.Uint32())
	}
	sum, bits := sha256.Sum256(key), ""
	for _, b := range append(key, sum[0]) {
		bits += fmt.Sprintf("%08b", b)
	}
	list, ws := strings.Fields(seedList), make([]string, n)
	for i := range ws {
		w, _ := strconv.ParseUint(bits[i*11:i*11+11], 2, 16)
		ws[i] = list[w]
	}
	return ws
}

// mistyped returns the phrase with its last words the other way round and one
// that is in no list: its checksum is wrong.
func mistyped(ws []string) []string {
	ws = slices.Clone(ws)
	ws[1] = "mistyped"
	slices.Reverse(ws[len(ws)-4:])
	return ws
}

// foreign returns as many words of no list that we have: each one backwards.
func foreign(ws []string) (out []string) {
	for _, w := range ws {
		b := []rune(w)
		slices.Reverse(b)
		out = append(out, string(b)+"é")
	}
	return out
}

// shownOf returns the first two words of ws that stand behind each other in text.
func shownOf(text string, ws []string) string {
	for i := range ws[1:] {
		if two := ws[i] + " " + ws[i+1]; strings.Contains(text, two) {
			return two
		}
	}
	return ""
}

// A wallet's seed phrase is hidden under its name in every file of settings, and
// known from there on, whether its checksum is right or not.
func TestSeedPhraseByItsName(t *testing.T) {
	names := strings.Fields("MNEMONIC WALLET_MNEMONIC SEED_PHRASE RECOVERY_PHRASE WALLET_SEED mnemonicPhrase seedWords SECRET_RECOVERY_PHRASE backup-phrase")
	for i, name := range names {
		phrase := seedPhrase(12+i%5*3, uint64(9600+i))
		for _, ws := range [][]string{phrase, mistyped(phrase), foreign(phrase)} {
			for _, f := range settingFiles {
				e, _ := newEngine(t, Config{})
				profile, phrase := ProfileDefault, strings.Join(ws, " ")
				if f.file == ".env" {
					profile = ProfileSecretHeavy
				}
				res, err := e.RedactFile(f.file, fmt.Sprintf(f.format, name, phrase), profile, fromFile)
				if err != nil {
					t.Fatal(err)
				}
				if two := shownOf(res.Text, ws); two != "" {
					t.Errorf("%s: %q shows %q", f.file, res.Text, two)
				} else if len(e.KnownHits("restored "+phrase+" today")) == 0 {
					t.Errorf("%s: %q leaves it unknown elsewhere", f.file, res.Text)
				}
			}
			e, _ := newEngine(t, Config{})
			if res, err := e.RedactField(name, strings.Join(ws, " "), ProfileDefault, fromFile); err != nil || shownOf(res.Text, ws) != "" {
				t.Errorf("%s: %q %v", name, res.Text, err)
			}
		}
	}
}

// A long phrase goes on in the next line, or stands below its name. By its checksum all
// of it is hidden; one of another language or with a wrong word is by its name, and that
// reaches to the end of its line.
func TestSeedPhraseOverTwoLines(t *testing.T) {
	phrase := seedPhrase(24, 4343)
	for _, f := range [][2]string{
		{"compose.yml", "MNEMONIC: \"%s\n  %s\"\n"}, {"values.yaml", "mnemonic: %s\n  %s\n"}, {"values.yaml", "mnemonic: >-\n  %s\n  %s\n"}, {"values.yaml", "mnemonic: |\n  %s\n  %s\n"},
		{"run.sh", "export MNEMONIC=\"%s \\\n%s\"\n"}, {"a.md", "Seed phrase: %s\n%s\n"}, {"a.md", "Seed phrase:\n\n    %s\n    %s\n"}, {"a.js", "const mnemonic = '%s ' +\n  '%s'\n"},
		{"a.py", "MNEMONIC = \"\"\"\n%s\n%s\n\"\"\"\n"}, {"a.json", `{"mnemonic": "%s\n%s"}`},
	} {
		for kind, ws := range map[string][]string{"right": phrase, "mistyped": mistyped(phrase), "of another language": foreign(phrase)} {
			e, _ := newEngine(t, Config{})
			res, err := e.RedactFile(f[0], fmt.Sprintf(f[1], strings.Join(ws[:12], " "), strings.Join(ws[12:], " ")), ProfileDefault, fromFile)
			if err != nil {
				t.Fatal(err)
			}
			gap := testkit.Works
			if kind != "right" && (f[0] == "a.md" || f[0] == "a.json") {
				gap = testkit.Leak // no line of it says that it goes on, or none is there
			}
			testkit.Check(t, gap, shownOf(res.Text, ws) == "", "%s, %s: %q", f[0], kind, res.Text)
		}
	}
}

// Of another language, too, a phrase is known by a name in English on its line. A name in
// its own language says nothing. Between the words of a Japanese one stand wide blanks.
func TestSeedPhraseOfAnotherLanguage(t *testing.T) {
	words := strings.Fields("あいこくしん いきなり うさぎ えいご おうさま かいてき きあい くうき けいけん こうえん さいふ しあい")
	for _, blank := range []string{" ", "\u3000", "\u00a0"} {
		for _, tc := range []struct {
			gap    testkit.Gap
			format string
		}{{testkit.Works, "mnemonic: %s\n"}, {testkit.Works, "MNEMONIC=\"%s\"\n"}, {testkit.Leak, "リカバリーフレーズ: %s\n"}} {
			e, _ := newEngine(t, Config{})
			res, err := e.RedactFile("values.yaml", fmt.Sprintf(tc.format, strings.Join(words, blank)), ProfileDefault, fromFile)
			if err != nil {
				t.Fatal(err)
			}
			testkit.Check(t, tc.gap, !strings.Contains(res.Text, words[2]), "%q between the words of %q: %q", blank, tc.format, res.Text)
		}
	}
}

// Without a name its words and their checksum tell it, whatever stands between
// them.
func TestSeedPhraseByItsChecksum(t *testing.T) {
	numbered := func(format string) func([]string) string {
		return func(ws []string) string {
			out := ""
			for i, w := range ws {
				out += fmt.Sprintf(format, i+1, w)
			}
			return out
		}
	}
	join := func(sep string) func([]string) string {
		return func(ws []string) string { return strings.Join(ws, sep) }
	}
	halves := func(sep string) func([]string) string {
		return func(ws []string) string {
			return strings.Join(ws[:len(ws)/2], " ") + sep + strings.Join(ws[len(ws)/2:], " ")
		}
	}
	forms := []struct {
		name, format string
		join         func([]string) string
		gap          testkit.Gap
	}{
		{"argument", `const w = new HDWalletProvider("%s", url)`, join(" "), ""}, {"call", `Wallet.fromMnemonic('%s')`, join(" "), ""},
		{"sentence", "Log in with %s and send the rest.", join(" "), ""}, {"after its name in a sentence", "My seed phrase %s was in the chat.", join(" "), ""},
		{"capitals", "%s", func(ws []string) string { return strings.ToUpper(strings.Join(ws, " ")) }, ""},
		{"list in code", `words = ["%s"]`, join(`", "`), ""}, {"list on lines", "words = [\n  \"%s\"\n]", join("\",\n  \""), ""}, {"commas", "key: %s", join(","), ""},
		{"JSON, which is read string by string", `["%s"]`, join(`", "`), testkit.Leak},
		{"numbers", "%s", numbered("%d. %s\n"), ""}, {"numbers in one line", "Words: %s", numbered("%d) %s "), ""}, {"numbers and stars", "%s", numbered("%d. **%s**\n"), ""}, {"table", "%s", numbered("| %d | %s "), ""},
		{"one to a line", "%s", join("\n"), ""}, {"two spaces", "'%s'", join("  "), ""}, {"line breaks written out", `"%s"`, join(`\n`), ""}, {"comment", "# old wallet:\n# %s", join(" "), ""},
		{"typographic quotes", "My wallet: “%s”…", join(" "), ""}, {"guillemets", "«%s»", join(" "), ""}, {"no-break spaces", "%s", join("\u00a0"), ""}, {"bullets", "• %s", join("\n• "), ""}, {"a form's answer", "GET /restore?m=%s HTTP/1.1", join("+"), ""},
		{"two strings", "w := \"%s\"", halves(" \" +\n\t\""), ""}, {"two strings of Python", "w = (\"%s\")", halves(" \"\n     \""), ""}, {"two lines", "%s", halves("\n"), ""}, {"two lines of a mail", "> %s", halves("\n> "), ""}, {"two parts", "1-12: %s", halves("\n13-24: "), ""},
		{"tags", "<li>%s</li>", join("</li><li>"), testkit.Leak}, {"objects", `[{w: "%s"}]`, join(`"}, {w: "`), testkit.Leak}, {"one name", "old_%s", join("_"), testkit.Leak}, {"a colour's code", "\x1b[32m%s\x1b[0m", join(" "), testkit.Leak},
	}
	for _, f := range forms {
		for _, n := range []int{12, 15, 18, 21, 24} {
			ws := seedPhrase(n, uint64(9700+n))
			e, _ := newEngine(t, Config{})
			text := fmt.Sprintf(f.format, f.join(ws)) + "\n"
			res, err := e.Redact(text, ProfileDefault, fromFile)
			if err != nil {
				t.Fatal(err)
			}
			shown := slices.IndexFunc(ws, func(w string) bool {
				return strings.Contains(strings.ToLower(res.Text), w) && !strings.Contains(strings.ToLower(f.format), w)
			})
			testkit.Check(t, f.gap, shown < 0, "%s: %q shows a word", f.name, res.Text)
		}
	}
	// Without a name either, a word is wrong, or they are of a list that we don't have.
	for name, ws := range map[string][]string{"mistyped": mistyped(seedPhrase(12, 9750)), "of another language": foreign(seedPhrase(12, 9751))} {
		e, _ := newEngine(t, Config{})
		res, err := e.Redact("My wallet: "+strings.Join(ws, " ")+"\n", ProfileDefault, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		testkit.Check(t, testkit.Leak, shownOf(res.Text, ws) == "", "%s: %q shows two words", name, res.Text)
	}
}

// Other words of the list stand around a phrase, or other phrases: however many they
// are, none of its words is shown. Where it stands alone, on a line, in quotes or
// behind a label, all around it stays as it was.
func TestSeedPhrasesAmongWords(t *testing.T) {
	each := func(format string) func([][]string) string {
		return func(phrases [][]string) (text string) {
			for i, ws := range phrases {
				text += strings.NewReplacer("{n}", strconv.Itoa(i+1), "{p}", strings.Join(ws, " ")).Replace(format)
			}
			return text
		}
	}
	words := func(before, format, after string) func([][]string) string {
		return func(phrases [][]string) (text string) {
			for _, ws := range phrases {
				text += before
				for i, w := range ws {
					text += strings.NewReplacer("{n}", strconv.Itoa(i+1), "{w}", w).Replace(format)
				}
				text += after
			}
			return text
		}
	}
	around := func(before, after string) func([][]string) string {
		return func(phrases [][]string) string { return before + strings.Join(phrases[0], " ") + after }
	}
	zoo, mixed := strings.Repeat("zoo ", 500), ""
	for i := range 300 {
		mixed += strings.Fields("primary leg hybrid thumb oak vessel cube grass duck jar canoe wasp yard blur")[(i*5+i/14)%14] + " "
	}
	const alone, among = true, false
	for _, f := range []struct {
		file  string
		write func([][]string) string
		alone bool
	}{
		{"wallets.txt", each("{p}\n"), alone}, {"wallets.txt", each("{p}\n\n"), alone}, {"wallets.txt", each("{n}. {p}\n"), alone}, {"wallets.txt", each("wallet {n}: {p}\n"), alone},
		{"wallets.csv", each("{n},{p}\n"), alone}, {"wallets.csv", each("cash,{p}\n"), alone}, {"wallets.md", each("| main | {p} |\n"), alone}, {"wallets.md", each("Main: “{p}”\n"), alone},
		{"wallets.yaml", each("- \"{p}\"\n"), alone}, {"wallets.yaml", each("- name: main\n  phrase: {p}\n"), alone}, {"wallets.yaml", each("- key: >\n    {p}\n"), alone},
		{"wallets.json", func(phrases [][]string) string { return "[" + each("\"{p}\", ")(phrases) + "\"\"]\n" }, alone}, {"wallets.py", each("    '{p}',\n"), alone},
		{"words.txt", words("", "{w}\n", "\n"), alone}, {"words.txt", words("", "{n}. {w}\n", "\n"), alone}, {"words.py", words("[", "'{w}', ", "],\n"), alone},
		{"a.log", around(zoo[:4*29]+"\n", "\n"), alone}, {"a.log", around(zoo+"\n", "\n"), alone},
		// No sign says where it begins or ends.
		{"words.txt", words("", "{w}\n", ""), among}, {"words.txt", words("", "{n}. {w}\n", ""), among}, {"words.txt", words("", "{w} ", ""), among}, {"words.yaml", words("-\n", "  - {w}\n", ""), among},
		{"words.py", func(phrases [][]string) string { return "WORDS = [" + words("", "'{w}', ", "")(phrases) + "]\n" }, among},
		{"wallets.txt", each("cash {p}\n"), among}, {"a.log", around(zoo, " "+zoo+"\n"), among}, {"a.log", around(mixed, " "+mixed+"\n"), among}, {"a.log", around(mixed+"\n", "\n"+mixed+"\n"), among},
		{"a.md", func(phrases [][]string) string { // the middle line can have a checksum of its own
			ws := slices.Clone(phrases[0])
			for i := 10; i < len(ws); i += 12 {
				ws[i] = "\n" + ws[i]
			}
			return "Here is my secret " + strings.ReplaceAll(strings.Join(ws, " "), " \n", "\n") + " of old.\n"
		}, among},
	} {
		for _, n := range []struct{ words, phrases int }{{12, 5}, {24, 3}} {
			var phrases [][]string
			var secret []string
			for i := range n.phrases {
				ws := seedPhrase(n.words, uint64(9940+i))
				secret = append(secret, ws...)
				ws[0], ws[n.words-1] = "\x01"+ws[0], ws[n.words-1]+"\x02" // where it begins and ends
				phrases = append(phrases, ws)
			}
			marked := f.write(phrases)
			text := strings.NewReplacer("\x01", "", "\x02", "").Replace(marked)
			e, _ := newEngine(t, Config{})
			res, err := e.RedactFile(f.file, text, ProfileDefault, fromFile)
			if err != nil {
				t.Fatal(err)
			}
			got := marker.Pattern.ReplaceAllString(res.Text, "{p}")
			if want := regexp.MustCompile("(?s)\x01.*?\x02").ReplaceAllString(marked, "{p}"); f.alone && got != want {
				t.Errorf("%s: %.300q\nbecame %.300q, not %.300q", f.file, text, got, want)
			}
			for _, w := range strings.FieldsFunc(got, func(r rune) bool { return !unicode.IsLetter(r) }) {
				if slices.Contains(secret, w) {
					t.Errorf("%s: %.300q\nshows %q: %.300q", f.file, text, w, got)
					break
				}
			}
		}
	}
}

// What isn't a phrase, or everybody's: those of the tools for tests, a list of
// words, a sentence about one, the mnemonic of an instruction.
func TestWordsThatAreNoSeedPhrase(t *testing.T) {
	public := []string{
		strings.Repeat("test ", 11) + "junk", strings.Repeat("abandon ", 11) + "about", strings.Repeat("abandon ", 23) + "art",
		"legal winner thank year wave sausage worth useful legal winner thank yellow",
		"myth like bonus scare over problem client lizard pioneer submit female collect",
		"candy maple cake sugar pudding cream honey rich smooth crumble sweet treat",
		"bottom drive obey lake curtain smoke basket hold race lonely fit walk",
	}
	var cases []inFile
	for _, p := range public {
		for _, f := range settingFiles {
			if !strings.HasPrefix(f.file, ".env") {
				cases = append(cases, inFile{"", f.file, strings.TrimSuffix(fmt.Sprintf(f.format, "MNEMONIC", p), "\n")})
			}
		}
		cases = append(cases, inFile{"", "hardhat.config.js", "accounts: { mnemonic: '" + p + "', count: 20 }"}, inFile{"", "a.sh", `anvil --mnemonic "` + p + `"`})
	}
	wrong := mistyped(seedPhrase(12, 9803))
	wrong[1] = "above"
	cases = append(cases,
		inFile{"", "a.md", "Our words: " + strings.Join(wrong, " ")}, inFile{"", "package.json", `{"keywords": ["` + strings.Join(wrong, `", "`) + `"]}`},
		inFile{"", "x86.json", `{"mnemonic": "vfmadd", "opcode": "98"}`}, inFile{"", "a.c", `ins.mnemonic = "move";`}, inFile{"", "a.py", "seed = 48174817"}, inFile{"", "a.py", `seed = "a word"`},
		inFile{"", "en.json", `{"mnemonic": "enter the twelve words that your wallet gave you when you made it"}`},
		inFile{"", "a.md", "The recovery phrase consists of twelve words that open the wallet on any other device."},
		inFile{"", "a.md", "Seed phrase: write down all words in this order and keep them in a safe place."},
		inFile{"", "a.sh", `MNEMONIC="word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11 word12"`},
		inFile{"", ".env.example", `MNEMONIC="word word word word word word word word word word word word"`},
	)
	expectReadable(t, cases)
}

// The list itself is no phrase, in any file, nor a part of it, however it is laid out.
func TestListOfSeedWords(t *testing.T) {
	list := strings.Fields(seedList)
	back := slices.Clone(list)
	slices.Reverse(back)
	var numbered, rows, some []string
	for i, w := range list {
		numbered, rows = append(numbered, fmt.Sprintf("%d,%s", i, w)), append(rows, fmt.Sprintf("(%d, '%s')", i, w))
		if i*i%7 == 2 {
			some = append(some, w)
		}
	}
	files := []struct{ file, text string }{
		{"english.txt", strings.Join(list, "\n")}, {"words.txt", strings.Join(list, " ")}, {"words.csv", strings.Join(numbered, "\n")}, {"words.sql", "INSERT INTO words VALUES " + strings.Join(rows, ", ") + ";"},
		{"words.json", `["` + strings.Join(list, `", "`) + `"]`}, {"words.yaml", "words:\n- " + strings.Join(list, "\n- ")}, {"words.js", "export default '" + strings.Join(list, "|") + "'.split('|')"},
		{"words.go", "var words = []string{\n\t\"" + strings.Join(list, "\",\n\t\"") + "\",\n}"}, {"words.py", "WORDS = ['" + strings.Join(list, "', '") + "']"},
		{"back.txt", strings.Join(back, "\n")}, {"twice.txt", strings.Join(append(back, back...), " ")}, {"some.txt", strings.Join(some, "\n")}, {"few.md", strings.Join(list[500:512], " ")},
		{"lists.go", "var fruit = []string{\"lemon\", \"cherry\", \"apple\", \"orange\", \"grape\"}\nvar pets = []string{\"mouse\", \"cat\", \"tiger\", \"dog\", \"horse\", \"fish\", \"parrot\"}"},
	}
	for columns := 2; columns <= 16; columns++ {
		text, lines := "", (len(list)+columns-1)/columns
		for i := range lines {
			for k := i; k < len(list); k += lines {
				text += fmt.Sprintf("%-10s", list[k])
			}
			text += "\n"
		}
		files = append(files, struct{ file, text string }{fmt.Sprintf("in %d columns", columns), text})
	}
	readable := func(file, text string) bool {
		e, _ := newEngine(t, Config{})
		res, err := e.RedactFile(file, text, ProfileDefault, fromFile)
		if err != nil {
			t.Fatal(err)
		}
		return res.Text == text
	}
	for _, f := range files {
		if !readable(f.file, f.text) {
			t.Errorf("%s: words of the list are hidden", f.file)
		}
	}
	// One on each line and more than 16 KB, words are cut whole, as a block of base64 is:
	// hexpm/hexpm's priv/fake/packages.txt and first_names.txt.
	testkit.Check(t, testkit.FalsePositive, readable("packages.txt", strings.Repeat(strings.Join(back, "\n")+"\n", 2)), "a long list of words is cut")
	// In no order at all, every eighth word begins some that have their checksum.
	r := rand.New(rand.NewPCG(9960, 77))
	r.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	testkit.Check(t, testkit.FalsePositive, readable("shuffled.txt", strings.Join(list, "\n")), "words of a list in no order are hidden")
}

// The checksum is what BIP39 says: the examples of the proposal have it.
func TestSeedChecksum(t *testing.T) {
	for n := 12; n <= 24; n += 3 {
		ws := seedPhrase(n, uint64(9900+n))
		if !seedOK(numbersOf(ws), 2) {
			t.Errorf("%d words of a wallet: no phrase", n)
		}
		wrong := 0
		for i := range uint64(256) {
			ws := slices.Clone(ws)
			ws[0] = strings.Fields(seedList)[testkit.Entropy(4, i)[0]]
			if !seedOK(numbersOf(ws), 2) {
				wrong++
			}
		}
		if wrong < 128 {
			t.Errorf("%d words with another one in the first place: %d of 256 have a wrong checksum", n, wrong)
		}
	}
	if len(seedNumbers()) != 2048 {
		t.Errorf("the list has %d words", len(seedNumbers()))
	}
}

func numbersOf(ws []string) (ns []int) {
	for _, w := range ws {
		ns = append(ns, seedNumbers()[w])
	}
	return ns
}
